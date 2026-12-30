// SPDX-License-Identifier: GPL-2.0-or-later
//! A TCP connection through the server, SIP022 3.1. Not implemented with the library, as it
//! sometimes sends a request header without data and padding, which servers must reject.

use crate::server::random;
use bytes::{BufMut, BytesMut};
use shadowsocks::config::ServerConfig;
use shadowsocks::context::SharedContext;
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::tcprelay::crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType};
use socket2::{SockRef, TcpKeepalive};
use std::io;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep, sleep};

const PADDING: u64 = 900;
/// Same values as in src/ss/tcp.c, where the reasons are given: keepalive to detect a peer that
/// disappeared, and the time after which data must have been acknowledged.
const IDLE: Duration = Duration::from_secs(600);
const PROBE: Duration = Duration::from_secs(30);
const PROBES: u32 = 4;
const GONE: Duration = Duration::from_secs(100);

pub struct Stream {
	inner: CryptoStream<TcpStream>,
	context: SharedContext,
	head: Head,
	/// The response header matches this request.
	checked: bool,
	/// Set while data may be unacknowledged: when to check it again.
	unacked: Option<Pin<Box<Sleep>>>,
}

/// Prepares a new connection. The keepalive of the app only reaches the engine.
pub fn prepare(s: &TcpStream) {
	_ = s.set_nodelay(true);
	_ = SockRef::from(s).set_tcp_keepalive(&TcpKeepalive::new().with_time(IDLE).with_interval(PROBE).with_retries(PROBES));
}

/// The request header, until it has been sent together with the first data.
enum Head {
	Waiting(Address),
	Sending { all: BytesMut, words: usize },
	Sent,
}

impl Stream {
	pub fn new(context: SharedContext, stream: TcpStream, config: &ServerConfig, target: Address) -> Stream {
		let inner =
			CryptoStream::from_stream_with_identity(&context, stream, StreamType::Client, config.method(), config.key(), config.identity_keys(), None);
		Stream { inner, context, head: Head::Waiting(target), checked: false, unacked: None }
	}

	fn expect_acks(&mut self, yes: bool) {
		_ = SockRef::from(self.inner.get_ref()).set_tcp_user_timeout(yes.then_some(GONE));
		self.unacked = yes.then(|| Box::pin(sleep(GONE)));
	}

	fn check_acks(&mut self, cx: &mut Context<'_>) {
		while let Some(timer) = &mut self.unacked
			&& timer.as_mut().poll(cx).is_ready()
		{
			if outstanding(self.inner.get_ref()) {
				timer.as_mut().reset(Instant::now() + GONE);
			} else {
				self.expect_acks(false);
			}
		}
	}
}

/// Whether data has not been acknowledged yet, tcp(7).
fn outstanding(s: &TcpStream) -> bool {
	let mut n: libc::c_int = 0;
	unsafe { libc::ioctl(s.as_raw_fd(), libc::TIOCOUTQ as _, &mut n) == 0 && n > 0 }
}

fn head(target: &Address, words: &[u8]) -> BytesMut {
	let padding = if words.is_empty() { 1 + random() % PADDING } else { 0 } as usize;
	let mut all = BytesMut::with_capacity(target.serialized_len() + 2 + padding + words.len());
	target.write_to_buf(&mut all);
	all.put_u16(padding as u16);
	all.put_bytes(0, padding);
	all.put_slice(words);
	all
}

impl AsyncWrite for Stream {
	/// Sends the request header with the first data, or without data on flush.
	fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
		let this = &mut *self;
		if this.unacked.is_none() {
			this.expect_acks(true);
		}
		loop {
			match &this.head {
				Head::Waiting(target) => this.head = Head::Sending { all: head(target, data), words: data.len() },
				Head::Sending { all, words } => {
					let words = *words;
					ready!(Pin::new(&mut this.inner).poll_write_encrypted(cx, all))?;
					this.head = Head::Sent;
					return Poll::Ready(Ok(words));
				}
				Head::Sent => return Pin::new(&mut this.inner).poll_write_encrypted(cx, data).map_err(Into::into),
			}
		}
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		self.inner.poll_flush(cx).map_err(Into::into)
	}

	fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		self.inner.poll_shutdown(cx).map_err(Into::into)
	}
}

impl AsyncRead for Stream {
	fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		let this = &mut *self;
		let before = buf.filled().len();
		this.check_acks(cx);
		ready!(Pin::new(&mut this.inner).poll_read_decrypted(cx, &this.context, buf))?;
		if !this.checked && buf.filled().len() > before {
			if this.inner.received_request_nonce() != Some(this.inner.sent_nonce()) {
				buf.set_filled(before);
				return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
			}
			this.checked = true;
		}
		Poll::Ready(Ok(()))
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::policy::Network;
	use crate::server::Server;
	use resolver::Via;
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	use tokio::net::TcpListener;
	use tokio::time::timeout;

	/// The timeout would also apply to keepalive probes of an idle connection.
	#[tokio::test(start_paused = true)]
	async fn data_must_be_acknowledged_in_time() {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let port = listener.local_addr().unwrap().port();
		let server = Server::new("127.0.0.1", port, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", Via::default()).unwrap();
		let mut s = server.connect(&Network::default(), ("192.0.2.1".to_string(), 80)).await.unwrap();
		let limit = |s: &Stream| SockRef::from(s.inner.get_ref()).tcp_user_timeout().unwrap();
		assert_eq!(SockRef::from(s.inner.get_ref()).tcp_keepalive_time().unwrap(), IDLE);
		assert_eq!(limit(&s), None);
		for _ in 0..2 {
			s.write_all(b"x").await.unwrap();
			assert_eq!(limit(&s), Some(GONE));
			// the kernel has acknowledged it
			assert!(timeout(GONE + PROBE, s.read_u8()).await.is_err());
			assert_eq!(limit(&s), None);
		}
	}

	#[test]
	fn a_header_has_data_or_padding() {
		let target = Address::from("203.0.113.1:443".parse::<std::net::SocketAddr>().unwrap());
		assert_eq!(&head(&target, b"x")[..], [1, 203, 0, 113, 1, 1, 187, 0, 0, b'x']);
		for _ in 0..10_000 {
			let all = head(&target, b"");
			let padding = u16::from_be_bytes([all[7], all[8]]) as usize;
			assert!((1..=900).contains(&padding) && all.len() == 9 + padding);
		}
	}
}
