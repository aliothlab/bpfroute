// SPDX-License-Identifier: GPL-2.0-or-later
//! The Shadowsocks 2022 server: how it is reached, and whether it answers.

use crate::journal::Health;
use crate::lookup::{self, clock};
use crate::stream::Stream;
use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::net::ConnectOpts;
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use shadowsocks::relay::udprelay::proxy_socket::ProxySocketError;
use shadowsocks::ProxySocket;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const METHOD: CipherKind = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
/// The system gives the first resolver of a network five seconds before it asks the next.
const RESOLVE: Duration = Duration::from_secs(10);
/// Seconds for which an address is used without asking again.
const SHORTEST: u32 = 60;
/// For each address but the last one.
const CONNECT: Duration = Duration::from_secs(3);
const CONNECT_LAST: Duration = Duration::from_secs(10);

/// What a trial asks for, as the module does.
const HOST: &str = "connectivitycheck.gstatic.com";
const REQUEST: &str = "GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n";
const ANSWER: Duration = Duration::from_millis(5500);

pub struct Server {
	host: String,
	port: u16,
	/// Who is asked for its address, or None for the resolver of the network.
	resolver: Option<IpAddr>,
	config: ServerConfig,
	context: SharedContext,
	known: Mutex<Option<Known>>,
}

/// What a name stands for in the network with this number, and until when.
struct Known {
	network: u64,
	until: u64,
	addresses: Vec<SocketAddr>,
}

impl Server {
	/// `key` is that of 2022-blake3-aes-256-gcm, in Base64.
	pub fn new(host: &str, port: u16, key: &str, resolver: Option<IpAddr>) -> Option<Server> {
		let config = ServerConfig::new((host, port), key, METHOD).ok()?;
		Some(Server { host: host.into(), port, resolver, config, context: Context::new_shared(ServerType::Local), known: Mutex::default() })
	}

	/// The app itself is outside of the VPN, so this goes to the network that the phone is in.
	async fn addresses(&self, network: u64) -> Result<Vec<SocketAddr>, Health> {
		if let Ok(ip) = self.host.parse::<IpAddr>() {
			return Ok(vec![(ip, self.port).into()]);
		}
		if let Some(k) = &*self.known.lock().unwrap()
			&& k.network == network
			&& k.until > clock()
		{
			return Ok(k.addresses.clone());
		}
		let found = match self.resolver {
			Some(r) => lookup::look_up(r, &self.host).await.map(|(all, ttl)| (all.into_iter().map(|ip| (ip, self.port).into()).collect(), ttl)),
			// the system has a cache of its own
			None => match timeout(RESOLVE, tokio::net::lookup_host((self.host.as_str(), self.port))).await {
				Ok(Ok(all)) => Some((all.collect::<Vec<_>>(), 0)),
				_ => None,
			},
		};
		let (addresses, ttl) = found.filter(|(all, _)| !all.is_empty()).ok_or(Health::Unresolved)?;
		let until = clock() + ttl.max(SHORTEST) as u64;
		*self.known.lock().unwrap() = Some(Known { network, until, addresses: addresses.clone() });
		Ok(addresses)
	}

	async fn dial(&self, network: u64) -> Result<TcpStream, Health> {
		let all = self.addresses(network).await?;
		for (i, a) in all.iter().enumerate() {
			let patience = if i + 1 < all.len() { CONNECT } else { CONNECT_LAST };
			if let Ok(Ok(s)) = timeout(patience, TcpStream::connect(a)).await {
				_ = s.set_nodelay(true);
				if i > 0
					&& let Some(k) = &mut *self.known.lock().unwrap()
				{
					// the next one begins with what works
					k.addresses.retain(|k| k != a);
					k.addresses.insert(0, *a);
				}
				return Ok(s);
			}
		}
		// the name may stand for another address by now
		*self.known.lock().unwrap() = None;
		Err(Health::Unreachable)
	}

	/// Nothing is sent to `target` before something is written.
	pub async fn connect(&self, network: u64, target: impl Into<Address>) -> Result<Stream, Health> {
		let s = self.dial(network).await?;
		Ok(Stream::new(self.context.clone(), s, &self.config, target.into()))
	}

	/// One real request. How many milliseconds it took to connect and to get an answer.
	pub async fn trial(&self, network: u64) -> Result<u32, Health> {
		self.addresses(network).await?;
		let began = Instant::now();
		let mut s = self.connect(network, (HOST.to_string(), 80)).await?;
		let mut first = [0; 1];
		let answer = async {
			s.write_all(REQUEST.as_bytes()).await?;
			s.read_exact(&mut first).await
		};
		match timeout(ANSWER, answer).await {
			Ok(Ok(_)) => Ok(began.elapsed().as_millis() as u32),
			_ => Err(Health::Silent),
		}
	}
}

/// The numbers of the packets of one session of the server that were seen: SIP022 3.2.
#[derive(Default)]
struct Window {
	session: u64,
	/// One more than the highest.
	next: u64,
	seen: [u64; Window::WORDS],
}

impl Window {
	const WORDS: usize = 16;
	const SIZE: u64 = Self::WORDS as u64 * 64;

	fn fresh(&mut self, n: u64) -> bool {
		if n >= self.next {
			for word in (self.next.div_ceil(64)..=n / 64).take(Self::WORDS) {
				self.seen[word as usize % Self::WORDS] = 0;
			}
			let Some(next) = n.checked_add(1) else { return false };
			self.next = next;
		} else if self.next - n > Self::SIZE - 64 {
			return false;
		}
		let (word, bit) = (&mut self.seen[(n / 64) as usize % Self::WORDS], 1 << (n % 64));
		let fresh = *word & bit == 0;
		*word |= bit;
		fresh
	}
}

/// A session of UDP with the server, which knows it by its number: it goes on from another address.
pub struct Session {
	socket: ProxySocket<shadowsocks::net::UdpSocket>,
	id: u64,
	packets: AtomicU64,
	/// The server's own session, and the one before it.
	windows: Mutex<[Window; 2]>,
}

impl Session {
	pub async fn open(server: &Server, network: u64, before: Option<Session>) -> Result<Session, Health> {
		let to = server.addresses(network).await?;
		let mut last = Err(Health::Unreachable);
		// apps see a larger MTU than the path to the server has
		let mut options = ConnectOpts::default();
		options.udp.allow_fragmentation = true;
		for a in to {
			let mut config = server.config.clone();
			config.set_addr(a);
			// fails when there is no way to that address
			if let Ok(socket) = ProxySocket::connect_with_opts(server.context.clone(), &config, &options).await {
				last = Ok(socket);
				break;
			}
		}
		let socket = last?;
		Ok(match before {
			Some(s) => Session { socket, ..s },
			None => Session { socket, id: random(), packets: AtomicU64::new(0), windows: Mutex::default() },
		})
	}

	pub async fn send(&self, to: SocketAddr, data: &[u8]) -> io::Result<()> {
		let mut control = UdpSocketControlData::default();
		control.client_session_id = self.id;
		control.packet_id = self.packets.fetch_add(1, Ordering::Relaxed);
		self.socket.send_with_ctrl(&to.into(), &control, data).await?;
		Ok(())
	}

	/// The next packet that the server sent for this session, at the start of `buf`.
	pub async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
		loop {
			match self.socket.recv_with_ctrl(buf).await {
				Ok((n, Address::SocketAddress(from), _, Some(c))) if c.client_session_id == self.id && self.fresh(c.server_session_id, c.packet_id) => {
					return Ok((n, from));
				}
				Ok(_) => {}
				Err(ProxySocketError::IoError(e)) => return Err(e),
				// not from the server, or too old
				Err(_) => {}
			}
		}
	}

	fn fresh(&self, session: u64, packet: u64) -> bool {
		let mut w = self.windows.lock().unwrap();
		if w[1].session == session && w[1].next > 0 {
			return w[1].fresh(packet);
		}
		if w[0].session != session || w[0].next == 0 {
			w.swap(0, 1);
			w[0] = Window { session, ..Window::default() };
		}
		w[0].fresh(packet)
	}
}

pub fn random() -> u64 {
	let mut n = [0; 8];
	// SAFETY: it writes the eight bytes that it is given
	let got = unsafe { libc::getrandom(n.as_mut_ptr().cast(), n.len(), 0) };
	assert_eq!(got, 8, "getrandom");
	u64::from_ne_bytes(n)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_packet_counts_once() {
		let mut w = Window::default();
		assert!(w.fresh(0) && !w.fresh(0));
		assert!(w.fresh(5) && w.fresh(3) && !w.fresh(3) && !w.fresh(5));
		assert!(w.fresh(1000) && w.fresh(999) && w.fresh(100) && !w.fresh(100));
		assert!(!w.fresh(1), "too old to tell");
		assert!(w.fresh(1_000_000) && !w.fresh(1000) && w.fresh(999_500) && !w.fresh(999_500));
		assert!(!w.fresh(u64::MAX));
	}

	#[test]
	fn every_packet_in_the_window_is_told_apart() {
		let mut w = Window::default();
		let order: Vec<u64> = (0..5000).map(|n| n ^ 63).collect();
		assert!(order.iter().all(|&n| w.fresh(n)));
		assert!(order.iter().all(|&n| !w.fresh(n)));
	}

	#[test]
	fn a_key_of_another_length_is_refused() {
		assert!(Server::new("203.0.113.1", 443, "c2hvcnQ=", None).is_none());
		assert!(Server::new("203.0.113.1", 443, &format!("{}=", "A".repeat(43)), None).is_some());
	}
}
