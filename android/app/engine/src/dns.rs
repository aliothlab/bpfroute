// SPDX-License-Identifier: GPL-2.0-or-later
//! Answers DNS queries of apps through the proxy or using the resolver of the network.
//!
//! The system has one cache for all apps. Direct and proxied apps may need different addresses for
//! the same name. Therefore all responses are sent to the system with a TTL of 0, so that it does
//! not cache them, and there are separate caches here.

use crate::engine::{Engine, RESOLVER, World};
use crate::journal::{Health, Protocol};
use crate::policy::Route;
use crate::server::{Server, Session, clock, random};
use resolver::message;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::timeout;

const CACHE: usize = 4096;
/// Maximum time for which a changed address may be used.
const LONGEST: u32 = 3600;
/// Timeout of each UDP attempt, before TCP is used.
const PATIENCE: [Duration; 2] = [Duration::from_millis(1000), Duration::from_millis(1000)];
const TCP: Duration = Duration::from_secs(8);
/// The session with the server is closed after this time without queries.
const IDLE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct Dns {
	cache: Mutex<HashMap<(Route, bool, Vec<u8>), (u64, Vec<u8>)>>,
	live: tokio::sync::Mutex<Option<Arc<Live>>>,
}

/// Session shared by all queries.
struct Live {
	session: Session,
	remote: SocketAddr,
	network: u64,
	server: Arc<Server>,
	waiting: Mutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>,
}

impl Dns {
	pub fn forget(&self) {
		self.cache.lock().unwrap().clear();
	}

	/// Returns None if there is no response. The system then sends the query again.
	pub async fn answer(&self, engine: &Arc<Engine>, uid: i32, q: &[u8], tcp: bool) -> Option<Vec<u8>> {
		let name = message::question(q)?;
		let world = engine.world.borrow().clone();
		let verdict = world.policy.of(uid);
		if verdict.route == Route::Reject {
			engine.journal.refuse(if tcp { Protocol::Tcp } else { Protocol::Udp }, uid, RESOLVER, verdict, None, world.policy.generation);
			return Some(message::refusal(q));
		}
		let key = (verdict.route, tcp, q[2..].to_vec());
		let known = self.cache.lock().unwrap().get(&key).filter(|(until, _)| *until > clock()).map(|(_, m)| m.clone());
		let mut m = match known {
			Some(m) => m,
			None => {
				let m = match verdict.route {
					Route::Proxy => self.by_proxy(engine, world.server.as_ref()?, &world, q, tcp).await?,
					_ => by_network(q).await?,
				};
				let a = message::read(&m)?;
				if a.ttl > 0 && message::lasting(&m) {
					self.keep(engine, &world, key, a.ttl, &m);
				}
				m
			}
		};
		m[..2].copy_from_slice(&q[..2]);
		let a = message::read(&m)?;
		a.clear_ttls(&mut m);
		engine.journal.learn(uid, &name, &a.addresses);
		Some(m)
	}

	fn keep(&self, engine: &Engine, world: &World, key: (Route, bool, Vec<u8>), ttl: u32, m: &[u8]) {
		let now = clock();
		let mut cache = self.cache.lock().unwrap();
		let current = |now: &World| (now.network.number, now.remote) == (world.network.number, world.remote);
		if !current(&engine.world.borrow()) {
			return;
		}
		if cache.len() >= CACHE {
			cache.retain(|_, (until, _)| *until > now);
			if cache.len() >= CACHE {
				cache.clear();
			}
		}
		cache.insert(key, (now + ttl.min(LONGEST) as u64, m.to_vec()));
	}

	/// Handles a response from another resolver used by an app.
	pub fn overhear(&self, engine: &Engine, uid: i32, m: &[u8]) {
		if m.len() > 12
			&& m[2] & 0x80 != 0
			&& let Some(a) = message::read(m)
		{
			let mut q = m.to_vec();
			q[2] = 0;
			if let Some(name) = message::question(&q) {
				engine.journal.learn(uid, &name, &a.addresses);
			}
		}
	}

	async fn by_proxy(&self, engine: &Arc<Engine>, server: &Arc<Server>, world: &World, q: &[u8], tcp: bool) -> Option<Vec<u8>> {
		if !tcp {
			for patience in PATIENCE {
				let live = match self.live(engine, server, world).await {
					Ok(live) => live,
					Err(health) => return engine.note(Err(health)),
				};
				if let Some(m) = live.ask(q, patience).await {
					engine.journal.answered(None);
					return Some(m);
				}
			}
		}
		// The server may not support UDP.
		let mut s = engine.note(server.connect(&world.network, world.remote).await)?;
		let answer = async {
			s.write_all(&message::framed(q)).await?;
			let mut m = vec![0; s.read_u16().await? as usize];
			s.read_exact(&mut m).await?;
			io::Result::Ok(m)
		};
		match timeout(TCP, answer).await {
			Ok(Ok(mut m)) if message::answers(&m, q) => {
				engine.journal.answered(None);
				if !tcp && m.len() > limit(q) {
					// the system sends the query again over TCP
					m = message::refusal(q);
					m[2] |= 2;
					m[3] &= 0xf0;
				}
				Some(m)
			}
			_ => {
				if engine.journal.doubt() {
					engine.doubt();
				}
				None
			}
		}
	}

	async fn live(&self, engine: &Arc<Engine>, server: &Arc<Server>, world: &World) -> Result<Arc<Live>, Health> {
		let mut slot = self.live.lock().await;
		if let Some(live) = &*slot
			&& (live.network, live.remote) == (world.network.number, world.remote)
			&& Arc::ptr_eq(&live.server, server)
		{
			return Ok(live.clone());
		}
		let session = Session::open(server, world.network.number, None).await?;
		let live = Arc::new(Live { session, remote: world.remote, network: world.network.number, server: server.clone(), waiting: Mutex::default() });
		*slot = Some(live.clone());
		let (engine, reader) = (engine.clone(), live.clone());
		tokio::spawn(async move {
			reader.read().await;
			let mut slot = engine.dns.live.lock().await;
			if slot.as_ref().is_some_and(|now| Arc::ptr_eq(now, &reader)) {
				*slot = None;
			}
		});
		Ok(live)
	}
}

/// Maximum size of a UDP response accepted by the system: RFC 6891 6.2.3, or 512.
fn limit(q: &[u8]) -> usize {
	// an OPT record at the end starts with the root domain and type 41
	match q.windows(5).rposition(|w| w[..3] == [0, 0, 41]) {
		Some(at) if q.get(11) != Some(&0) => u16::from_be_bytes([q[at + 3], q[at + 4]]).max(512) as usize,
		_ => 512,
	}
}

impl Live {
	async fn read(&self) {
		let mut buf = vec![0; 65536];
		loop {
			match timeout(IDLE, self.session.receive(&mut buf)).await {
				Ok(Ok((n, from))) if from == self.remote && n > 12 => {
					let id = u16::from_be_bytes([buf[0], buf[1]]);
					if let Some(to) = self.waiting.lock().unwrap().remove(&id) {
						_ = to.send(buf[..n].to_vec());
					}
				}
				Ok(Ok(_)) => {}
				Ok(Err(_)) => return,
				Err(_) if self.waiting.lock().unwrap().is_empty() => return,
				Err(_) => {}
			}
		}
	}

	async fn ask(&self, q: &[u8], patience: Duration) -> Option<Vec<u8>> {
		let (tx, rx) = oneshot::channel();
		let id = {
			let mut waiting = self.waiting.lock().unwrap();
			let id = (0..16).map(|_| random() as u16).find(|id| !waiting.contains_key(id))?;
			waiting.insert(id, tx);
			id
		};
		let mut mine = q.to_vec();
		mine[..2].copy_from_slice(&id.to_be_bytes());
		let answer = match self.session.send(self.remote, &mine).await {
			Ok(()) => timeout(patience, rx).await.ok().and_then(Result::ok),
			Err(_) => None,
		};
		self.waiting.lock().unwrap().remove(&id);
		answer.filter(|m| message::answers(m, q))
	}
}

/// Handles queries of the system over TCP, RFC 1035 4.2.2.
pub async fn serve(engine: Arc<Engine>, uid: i32, mut s: impl AsyncRead + AsyncWrite + Unpin) -> io::Result<()> {
	loop {
		let mut q = vec![0; s.read_u16().await? as usize];
		s.read_exact(&mut q).await?;
		let Some(m) = engine.dns.answer(&engine, uid, &q, true).await else { return Ok(()) };
		s.write_all(&message::framed(&m)).await?;
	}
}

/// Queries the resolver of the current network, like the system does.
#[cfg(target_os = "android")]
async fn by_network(q: &[u8]) -> Option<Vec<u8>> {
	use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
	use tokio::io::Interest;
	use tokio::io::unix::AsyncFd;

	#[link(name = "android")]
	unsafe extern "C" {
		fn android_res_nsend(network: u64, msg: *const u8, len: usize, flags: u32) -> i32;
		fn android_res_nresult(fd: i32, rcode: *mut i32, answer: *mut u8, len: usize) -> i32;
	}
	// SAFETY: only reads q
	let fd = unsafe { android_res_nsend(0, q.as_ptr(), q.len(), 0) };
	if fd < 0 {
		return None;
	}
	// SAFETY: a new descriptor, owned by us and unchanged while it exists
	let fd = unsafe { AsyncFd::register_with_interest(OwnedFd::from_raw_fd(fd), Interest::READABLE) }.ok()?;
	_ = timeout(Duration::from_secs(30), fd.readable()).await.ok()?.ok()?;
	let mut m = vec![0; 65535];
	let mut rcode = 0;
	let raw = {
		let raw = fd.as_raw_fd();
		// android_res_nresult() closes the descriptor. SAFETY: duplicates an open descriptor
		let copy = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 0) };
		drop(fd);
		copy
	};
	if raw < 0 {
		return None;
	}
	// SAFETY: writes at most the given length
	let n = unsafe { android_res_nresult(raw, &mut rcode, m.as_mut_ptr(), m.len()) };
	m.truncate(usize::try_from(n).ok()?);
	message::answers(&m, q).then_some(m)
}

/// In tests on the host, they set the address of the resolver.
#[cfg(not(target_os = "android"))]
pub static NETWORK: std::sync::OnceLock<SocketAddr> = std::sync::OnceLock::new();

#[cfg(not(target_os = "android"))]
async fn by_network(q: &[u8]) -> Option<Vec<u8>> {
	let s = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
	s.send_to(q, NETWORK.get()?).await.ok()?;
	let mut m = vec![0; 65535];
	let n = timeout(Duration::from_secs(5), s.recv(&mut m)).await.ok()?.ok()?;
	m.truncate(n);
	message::answers(&m, q).then_some(m)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn response_size_is_limited_by_the_query() {
		let mut q = message::query(1, "example.com", 1).unwrap();
		assert_eq!(limit(&q), 512);
		q[11] = 1;
		q.extend([0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
		assert_eq!(limit(&q), 4096);
	}
}
