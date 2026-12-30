// SPDX-License-Identifier: GPL-2.0-or-later
//! Connections to the Shadowsocks 2022 server, and its state.

use crate::journal::Health;
use crate::policy::Links;
use crate::stream::Stream;
use resolver::lookup::ROOTS;
use resolver::{Via, look_up};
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
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::OnceCell;
use tokio::time::timeout;

const METHOD: CipherKind = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
/// Minimum time in seconds for which an address is used.
const SHORTEST: u32 = 60;
/// Time in seconds for which a failed resolution is remembered.
const AGAIN: u32 = 2;
/// Timeout for each address except the last one.
const CONNECT: Duration = Duration::from_secs(3);
const CONNECT_LAST: Duration = Duration::from_secs(10);

/// Host name used for tests, same as in the module.
const HOST: &str = "connectivitycheck.gstatic.com";
const REQUEST: &str = "GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n";
const ANSWER: Duration = Duration::from_millis(5500);

pub struct Server {
	host: String,
	port: u16,
	/// Resolvers for its host name.
	via: Via,
	config: ServerConfig,
	context: SharedContext,
	known: Mutex<Option<Known>>,
}

/// Result of the resolution in the network with this number.
struct Known {
	network: u64,
	lookup: Arc<OnceCell<Lookup>>,
	/// The address that worked when another one had failed.
	works: Option<SocketAddr>,
}

/// Result of a resolution, and when it expires.
struct Lookup {
	until: u64,
	addresses: Result<Vec<SocketAddr>, Health>,
}

impl Known {
	/// Whether it is still valid or in progress. Concurrent requests wait for the same result.
	fn current(&self, network: u64) -> bool {
		self.network == network && self.lookup.get().is_none_or(|l| l.until > clock())
	}
}

impl Server {
	/// `key` is a Base64 key for 2022-blake3-aes-256-gcm.
	pub fn new(host: &str, port: u16, key: &str, via: Via) -> Option<Server> {
		let config = ServerConfig::new((host, port), key, METHOD).ok()?;
		Some(Server { host: host.into(), port, via, config, context: Context::new_shared(ServerType::Local), known: Mutex::default() })
	}

	/// Uses the current network of the phone, as the app itself is excluded from the VPN.
	async fn addresses(&self, network: u64) -> Result<Vec<SocketAddr>, Health> {
		if let Ok(ip) = self.host.parse::<IpAddr>() {
			return Ok(vec![(ip, self.port).into()]);
		}
		let (lookup, works) = {
			let mut known = self.known.lock().unwrap();
			let k = match known.take() {
				Some(k) if k.current(network) => known.insert(k),
				_ => known.insert(Known { network, lookup: Arc::default(), works: None }),
			};
			(k.lookup.clone(), k.works)
		};
		let mut addresses = lookup.get_or_init(|| self.look_up()).await.addresses.clone()?;
		// stable, so that the order of the others is kept
		addresses.sort_by_key(|a| Some(*a) != works);
		Ok(addresses)
	}

	async fn look_up(&self) -> Lookup {
		let (ttl, addresses) = match look_up(&self.host, &self.via, Path::new(ROOTS)).await {
			Ok(found) => (found.ttl.max(SHORTEST), Ok(found.addresses.into_iter().map(|ip| (ip, self.port).into()).collect())),
			Err(fault) => (AGAIN, Err(Health::Unresolved(fault.reason))),
		};
		Lookup { until: clock() + ttl as u64, addresses }
	}

	async fn dial(&self, network: u64, links: &Links) -> Result<TcpStream, Health> {
		let all = self.addresses(network).await?;
		for (i, a) in all.iter().enumerate() {
			let patience = if i + 1 < all.len() { CONNECT } else { CONNECT_LAST };
			if let Ok(Ok(s)) = timeout(patience, TcpStream::connect(a)).await {
				_ = s.set_nodelay(true);
				if i > 0
					&& let Some(k) = &mut *self.known.lock().unwrap()
				{
					// try this address first next time
					k.works = Some(*a);
				}
				return Ok(s);
			}
		}
		// the address of the name may have changed
		*self.known.lock().unwrap() = None;
		Err(if all.iter().any(|a| links.local(a.ip())) { Health::Local } else { Health::Unreachable })
	}

	/// The request for `target` is sent with the first data.
	pub async fn connect(&self, network: u64, links: &Links, target: impl Into<Address>) -> Result<Stream, Health> {
		let s = self.dial(network, links).await?;
		Ok(Stream::new(self.context.clone(), s, &self.config, target.into()))
	}

	/// Sends a request through the server. Returns the time until the response in milliseconds.
	pub async fn trial(&self, network: u64, links: &Links) -> Result<u32, Health> {
		self.addresses(network).await?;
		let began = Instant::now();
		let mut s = self.connect(network, links, (HOST.to_string(), 80)).await?;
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

/// Sliding window of the packet IDs received in a session of the server, SIP022 3.2.
#[derive(Default)]
struct Window {
	session: u64,
	/// Highest ID plus one.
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

/// A UDP session with the server. It is identified by its ID, so the address of the client may
/// change.
pub struct Session {
	socket: ProxySocket<shadowsocks::net::UdpSocket>,
	id: u64,
	packets: AtomicU64,
	/// For the current session of the server and the previous one.
	windows: Mutex<[Window; 2]>,
}

impl Session {
	pub async fn open(server: &Server, network: u64, before: Option<Session>) -> Result<Session, Health> {
		let to = server.addresses(network).await?;
		let mut last = Err(Health::Unreachable);
		// the MTU of the interface is larger than that of the path to the server
		let mut options = ConnectOpts::default();
		options.udp.allow_fragmentation = true;
		for a in to {
			let mut config = server.config.clone();
			config.set_addr(a);
			// fails if there is no route to the address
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

	/// Receives the next packet of this session into `buf`.
	pub async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
		loop {
			match self.socket.recv_with_ctrl(buf).await {
				Ok((n, Address::SocketAddress(from), _, Some(c))) if c.client_session_id == self.id && self.fresh(c.server_session_id, c.packet_id) => {
					return Ok((n, from));
				}
				Ok(_) => {}
				Err(ProxySocketError::IoError(e)) => return Err(e),
				// not authentic, or a replay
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

/// Time in seconds, including suspend.
pub fn clock() -> u64 {
	let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
	// SAFETY: only writes to t
	unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
	t.tv_sec as u64
}

pub fn random() -> u64 {
	let mut n = [0; 8];
	// SAFETY: writes to the eight bytes of n
	let got = unsafe { libc::getrandom(n.as_mut_ptr().cast(), n.len(), 0) };
	assert_eq!(got, 8, "getrandom");
	u64::from_ne_bytes(n)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn replayed_packets_are_rejected() {
		let mut w = Window::default();
		assert!(w.fresh(0) && !w.fresh(0));
		assert!(w.fresh(5) && w.fresh(3) && !w.fresh(3) && !w.fresh(5));
		assert!(w.fresh(1000) && w.fresh(999) && w.fresh(100) && !w.fresh(100));
		assert!(!w.fresh(1), "below the window");
		assert!(w.fresh(1_000_000) && !w.fresh(1000) && w.fresh(999_500) && !w.fresh(999_500));
		assert!(!w.fresh(u64::MAX));
	}

	#[test]
	fn all_packets_in_the_window_are_tracked() {
		let mut w = Window::default();
		let order: Vec<u64> = (0..5000).map(|n| n ^ 63).collect();
		assert!(order.iter().all(|&n| w.fresh(n)));
		assert!(order.iter().all(|&n| !w.fresh(n)));
	}

	#[test]
	fn keys_with_a_wrong_length_are_rejected() {
		assert!(Server::new("203.0.113.1", 443, "c2hvcnQ=", Via::default()).is_none());
		assert!(Server::new("203.0.113.1", 443, &format!("{}=", "A".repeat(43)), Via::default()).is_some());
	}

	/// A resolver that counts queries and returns the given result.
	async fn resolver(rcode: u8) -> (String, Arc<AtomicU64>) {
		let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
		let (at, count) = (s.local_addr().unwrap().to_string(), Arc::new(AtomicU64::new(0)));
		let queries = count.clone();
		tokio::spawn(async move {
			let mut m = [0; 512];
			while let Ok((n, from)) = s.recv_from(&mut m).await {
				queries.fetch_add(1, Ordering::SeqCst);
				tokio::time::sleep(Duration::from_millis(50)).await;
				let mut m = m[..n].to_vec();
				(m[2], m[3]) = (0x81, 0x80 | rcode);
				if rcode == 0 && m[n - 3] == 1 {
					m[7] = 1;
					m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1]);
				}
				s.send_to(&m, from).await.unwrap();
			}
		});
		(at, count)
	}

	async fn all_at_once(server: &Arc<Server>, network: u64) -> Result<Vec<SocketAddr>, Health> {
		let mut all = tokio::task::JoinSet::new();
		for _ in 0..50 {
			let server = server.clone();
			all.spawn(async move { server.addresses(network).await });
		}
		let mut all = all.join_all().await;
		assert!(all.windows(2).all(|w| w[0] == w[1]));
		all.pop().unwrap()
	}

	#[tokio::test]
	async fn concurrent_connections_share_a_lookup() {
		let key = format!("{}=", "A".repeat(43));
		let server = |at: &str| Arc::new(Server::new("vpn.example", 443, &key, Via { resolvers: vec![at.parse().unwrap()], bootstrap: None }).unwrap());
		let (at, queries) = resolver(0).await;
		let s = server(&at);
		for (network, sum) in [(1, 2), (1, 2), (2, 4)] {
			assert_eq!(all_at_once(&s, network).await, Ok(vec!["192.0.2.1:443".parse().unwrap()]));
			assert_eq!(queries.load(Ordering::SeqCst), sum, "A and AAAA, once in each network");
		}
		let (at, queries) = resolver(2).await;
		let s = server(&at);
		for sum in [2, 4] {
			let reason = all_at_once(&s, 1).await.unwrap_err().reason();
			assert_eq!((reason.as_deref(), queries.load(Ordering::SeqCst)), (Some("refused"), sum));
			tokio::time::sleep(Duration::from_secs(AGAIN as u64 + 1)).await;
		}
	}
}
