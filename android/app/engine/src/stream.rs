// SPDX-License-Identifier: GPL-2.0-or-later
//! A connection through the server: SIP022 3.1. The one that comes with the library sends a
//! head without data and without padding now and then, which a server has to refuse.

use crate::server::random;
use bytes::{BufMut, BytesMut};
use shadowsocks::config::ServerConfig;
use shadowsocks::context::SharedContext;
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::tcprelay::crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

const PADDING: u64 = 900;

pub struct Stream {
	inner: CryptoStream<TcpStream>,
	context: SharedContext,
	head: Head,
	/// The first words of the server have shown that they answer this request.
	checked: bool,
}

/// Where to go, until it was sent together with the first words.
enum Head {
	Waiting(Address),
	Sending { all: BytesMut, words: usize },
	Sent,
}

impl Stream {
	pub fn new(context: SharedContext, stream: TcpStream, config: &ServerConfig, target: Address) -> Stream {
		let inner =
			CryptoStream::from_stream_with_identity(&context, stream, StreamType::Client, config.method(), config.key(), config.identity_keys(), None);
		Stream { inner, context, head: Head::Waiting(target), checked: false }
	}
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
	/// The head goes with the first words, or alone when there are none.
	fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
		let this = &mut *self;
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
