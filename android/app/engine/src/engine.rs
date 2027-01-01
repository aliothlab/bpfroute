// SPDX-License-Identifier: GPL-2.0-or-later
//! Reads packets from the interface and passes them to their connections.

use crate::dns::Dns;
use crate::journal::{Health, Journal, Protocol};
use crate::packet::{self, Head, Kind, Parts};
use crate::policy::{Links, Network, Policy, Route, Verdict, Why};
use crate::server::Server;
use crate::{tcp, udp};
use bytes::{Bytes, BytesMut};
use std::collections::HashMap;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::sleep;

/// MTU of the interface. There is no physical link that would require smaller packets.
pub const MTU: usize = 9000;
/// Address of the resolver in the VPN.
pub const RESOLVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 53);
/// A connection may need two descriptors, and the limit for a process on Android is 32768.
const CONNECTIONS: usize = 8192;
/// Maximum number of owner lookups for connections above the limit. Others are rejected without a
/// record.
const ASKED: usize = 64;
/// Queue length of a connection in packets. The window is smaller.
const QUEUE: usize = 256;
/// Maximum number of concurrent owner lookups. The others wait in the order of their packets.
const LOOKUPS: usize = 8;
/// Delays between attempts to look up the owner of a socket.
const AGAIN: [Duration; 2] = [Duration::from_millis(50), Duration::from_millis(200)];
/// Time to wait for another packet of a socket without an owner, which shows that the socket still
/// exists. TCP retransmits a SYN after one second, RFC 6298.
pub const REPEAT: Duration = Duration::from_secs(3);

/// Functions provided by the system.
pub trait Host: Send + Sync + 'static {
	/// Returns the UID of the socket, or -1. Blocks.
	fn owner(&self, tcp: bool, src: SocketAddr, dst: SocketAddr) -> i32;
}

/// State that can change while there are connections.
#[derive(Clone)]
pub struct World {
	pub policy: Arc<Policy>,
	pub server: Option<Arc<Server>>,
	/// Resolver used through the proxy.
	pub remote: SocketAddr,
	pub network: Network,
}

pub struct Engine {
	host: Arc<dyn Host>,
	pub journal: Arc<Journal>,
	pub world: watch::Sender<World>,
	pub dns: Dns,
	lookups: Arc<Semaphore>,
	/// Dropping it closes everything that belongs to the interface.
	running: Mutex<Option<watch::Sender<()>>>,
}

type Table<K> = Mutex<HashMap<K, mpsc::Sender<Bytes>>>;

/// State of an interface.
pub struct Tun {
	pub engine: Arc<Engine>,
	fd: AsyncFd<OwnedFd>,
	tcp: Table<(SocketAddr, SocketAddr)>,
	udp: Table<SocketAddr>,
	beyond: Arc<Semaphore>,
	stopped: watch::Receiver<()>,
}

/// Entry of a connection in the table used by the reader of the interface.
pub struct Entry<K: Eq + Hash + Copy> {
	pub tun: Arc<Tun>,
	pub queue: mpsc::Receiver<Bytes>,
	key: K,
	table: fn(&Tun) -> &Table<K>,
}

impl<K: Eq + Hash + Copy> Drop for Entry<K> {
	fn drop(&mut self) {
		self.queue.close();
		let mut all = (self.table)(&self.tun).lock().unwrap();
		// it may have been replaced in the meantime
		if all.get(&self.key).is_some_and(mpsc::Sender::is_closed) {
			all.remove(&self.key);
		}
	}
}

impl Engine {
	pub fn new(host: Arc<dyn Host>) -> Arc<Engine> {
		Arc::new(Engine {
			host,
			journal: Journal::new(),
			world: watch::Sender::new(World { policy: Arc::new(Policy::closed()), server: None, remote: SocketAddr::new(Ipv4Addr::new(1, 1, 1, 1).into(), 53), network: Network::default() }),
			dns: Dns::default(),
			lookups: Arc::new(Semaphore::new(LOOKUPS)),
			running: Mutex::default(),
		})
	}

	/// Uses this interface from now on, and closes the previous one. Must be called in the runtime.
	pub fn start(self: &Arc<Self>, fd: OwnedFd) -> io::Result<()> {
		// SAFETY: only sets a flag of an owned descriptor
		unsafe {
			let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
			if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
				return Err(io::Error::last_os_error());
			}
		}
		let (stop, stopped) = watch::channel(());
		// SAFETY: an OwnedFd does not change its descriptor while it exists
		let fd = unsafe { AsyncFd::register(fd) }?;
		let tun = Arc::new(Tun { engine: self.clone(), fd, tcp: Table::default(), udp: Table::default(), beyond: Arc::new(Semaphore::new(ASKED)), stopped });
		tokio::spawn(tun.read());
		*self.running.lock().unwrap() = Some(stop);
		Ok(())
	}

	pub fn stop(&self) {
		*self.running.lock().unwrap() = None;
	}

	pub fn set_policy(&self, policy: Policy) {
		let policy = Arc::new(policy);
		let old = self.world.borrow().policy.clone();
		self.world.send_modify(|w| w.policy = policy.clone());
		self.journal.forget_troubles(|uid| old.of(uid).route == policy.of(uid).route);
	}

	pub fn set_server(&self, server: Option<Server>) {
		self.world.send_modify(|w| w.server = server.map(Arc::new));
		self.dns.forget();
		self.journal.forget_server();
	}

	pub fn set_remote(&self, ip: IpAddr) {
		self.world.send_modify(|w| w.remote = SocketAddr::new(ip, 53));
		self.dns.forget();
	}

	pub fn set_links(&self, links: Links) {
		self.world.send_modify(|w| w.network.links = Arc::new(links));
	}

	pub fn network_changed(&self) {
		self.world.send_modify(|w| w.network.number += 1);
		self.dns.forget();
		self.journal.forget_server();
	}

	/// The system may not find the owner while the VPN is being re-established or under load.
	/// Therefore the lookup is repeated before the owner is considered unknown.
	pub async fn owner(&self, tcp: bool, src: SocketAddr, dst: SocketAddr) -> i32 {
		for wait in AGAIN {
			let uid = self.ask(tcp, src, dst).await;
			if uid >= 0 {
				return uid;
			}
			sleep(wait).await;
		}
		self.ask(tcp, src, dst).await
	}

	async fn ask(&self, tcp: bool, src: SocketAddr, dst: SocketAddr) -> i32 {
		let host = self.host.clone();
		let permit = self.lookups.clone().acquire_owned().await;
		let lookup = move || {
			// a lookup continues if nobody waits for it anymore
			let _permit = permit;
			host.owner(tcp, src, dst)
		};
		tokio::task::spawn_blocking(lookup).await.unwrap_or(-1)
	}

	/// Tests whether the server responds.
	pub fn doubt(self: &Arc<Self>) {
		let engine = self.clone();
		tokio::spawn(async move {
			let world = engine.world.borrow().clone();
			let Some(server) = world.server else { return };
			let result = server.trial(&world.network).await;
			let now = engine.world.borrow().clone();
			if now.network.number != world.network.number || !now.server.is_some_and(|s| Arc::ptr_eq(&s, &server)) {
				return;
			}
			match result {
				Ok(_) => engine.journal.answered(None),
				Err(health) => engine.journal.failed(health),
			}
		});
	}

	/// Records errors of the server.
	pub fn note<T>(&self, result: Result<T, Health>) -> Option<T> {
		match result {
			Ok(t) => {
				self.journal.reached();
				Some(t)
			}
			Err(health) => {
				self.journal.failed(health);
				None
			}
		}
	}
}

impl Tun {
	async fn read(self: Arc<Self>) {
		let mut stopped = self.stopped.clone();
		let mut buf = BytesMut::new();
		let mut parts = Parts::default();
		loop {
			tokio::select! {
				biased;
				_ = stopped.changed() => return,
				ready = self.fd.readable() => {
					let Ok(mut ready) = ready else { return };
					// yield to other tasks regularly
					for _ in 0..64 {
						buf.reserve(MTU);
						match ready.try_io(|fd| self.read_one(fd, &mut buf)) {
							Ok(Ok(0)) => return,
							Ok(Ok(_)) => {
								if let Some(p) = parts.join(buf.split().freeze()) {
									self.take(p);
								}
							}
							Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
							// the system has removed the interface
							Ok(Err(_)) => return,
							Err(_) => break,
						}
					}
				}
			}
			tokio::task::yield_now().await;
		}
	}

	fn read_one(&self, fd: &AsyncFd<OwnedFd>, buf: &mut BytesMut) -> io::Result<usize> {
		// SAFETY: the buffer is empty and has space for MTU bytes
		unsafe {
			let n = libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), MTU);
			if n < 0 {
				return Err(io::Error::last_os_error());
			}
			buf.set_len(n as usize);
			Ok(n as usize)
		}
	}

	/// Sends a packet to the system. If there is no space, it is dropped, as on any network.
	pub fn write(&self, p: &[u8]) {
		// SAFETY: only reads p
		_ = unsafe { libc::write(self.fd.as_raw_fd(), p.as_ptr().cast(), p.len()) };
	}

	fn take(self: &Arc<Self>, p: Bytes) {
		let Some(head) = packet::read(&p) else { return };
		match head.kind {
			Kind::Tcp { syn, ack, rst } => {
				let key = (head.src, head.dst);
				let Some(p) = pass(&self.tcp, &key, p) else { return };
				if !syn || ack || rst {
					self.refuse(&head, &p);
				} else if let Some((entry, _)) = self.open(|t| &t.tcp, key) {
					tokio::spawn(tcp::run(entry, head, p));
				} else {
					self.beyond(head, p);
				}
			}
			Kind::Udp if head.dst == RESOLVER => {
				tokio::spawn(udp::query(self.clone(), head, p));
			}
			// Only port 53 is supported, as in tcp.rs.
			Kind::Udp if head.dst.ip() == RESOLVER.ip() => self.refuse(&head, &p),
			Kind::Udp => {
				let key = head.src;
				let Some(p) = pass(&self.udp, &key, p) else { return };
				if let Some((entry, first)) = self.open(|t| &t.udp, key) {
					_ = first.try_send(p);
					tokio::spawn(udp::run(entry, key));
				} else {
					self.beyond(head, p);
				}
			}
			// The system can only look up the owners of TCP and UDP sockets.
			Kind::Other(_) => {
				let policy = self.engine.world.borrow().policy.clone();
				self.reject(&policy, -1, Some(Why::Protocol), &head, &p);
			}
		}
	}

	fn open<K: Eq + Hash + Copy>(self: &Arc<Self>, table: fn(&Tun) -> &Table<K>, key: K) -> Option<(Entry<K>, mpsc::Sender<Bytes>)> {
		let mut all = table(self).lock().unwrap();
		if all.len() >= CONNECTIONS {
			return None;
		}
		let (tx, queue) = mpsc::channel(QUEUE);
		all.insert(key, tx.clone());
		Some((Entry { tun: self.clone(), queue, key, table }, tx))
	}

	/// Rejects packets above the connection limit.
	fn beyond(self: &Arc<Self>, head: Head, p: Bytes) {
		let Ok(permit) = self.beyond.clone().try_acquire_owned() else { return self.refuse(&head, &p) };
		let tun = self.clone();
		tokio::spawn(async move {
			let uid = tun.engine.owner(matches!(head.kind, Kind::Tcp { .. }), head.src, head.dst).await;
			let policy = tun.engine.world.borrow().policy.clone();
			let why = (policy.of(uid).route != Route::Reject).then_some(Why::Full);
			tun.reject(&policy, uid, why, &head, &p);
			drop(permit);
		});
	}

	pub fn is_over(&self) -> bool {
		self.stopped.has_changed().is_err()
	}

	/// Rejects a packet of an app and records it.
	pub fn reject(&self, policy: &Policy, uid: i32, why: Option<Why>, head: &Head, p: &[u8]) {
		let protocol = match head.kind {
			Kind::Tcp { .. } => Protocol::Tcp,
			Kind::Udp => Protocol::Udp,
			Kind::Other(n) => Protocol::Other(n),
		};
		self.engine.journal.refuse(protocol, uid, head.dst, policy.of(uid), why, policy.generation);
		self.refuse(head, p);
	}

	/// Sends an error to the app, so that it does not wait for a timeout.
	pub fn refuse(&self, head: &Head, p: &[u8]) {
		if head.many {
			return;
		}
		match head.kind {
			Kind::Tcp { .. } => {
				if let Some(r) = packet::reset(head, p) {
					self.write(&r);
				}
			}
			_ => self.write(&packet::unreachable(head, p)),
		}
	}
}

/// Returns the packet if there is no connection for it.
fn pass<K: Eq + Hash>(table: &Table<K>, key: &K, p: Bytes) -> Option<Bytes> {
	match table.lock().unwrap().get(key) {
		None => Some(p),
		Some(queue) => match queue.try_send(p) {
			Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => None,
			Err(mpsc::error::TrySendError::Closed(p)) => Some(p),
		},
	}
}

/// Completes when connections with this verdict must be closed.
pub async fn outdated(tun: &Tun, uid: i32, verdict: Verdict, server: Option<Arc<Server>>) {
	let mut stopped = tun.stopped.clone();
	let mut world = tun.engine.world.subscribe();
	let gone = world.wait_for(|w| {
		w.policy.of(uid).route != verdict.route
			|| server.as_ref().is_some_and(|s| !w.server.as_ref().is_some_and(|now| Arc::ptr_eq(s, now)))
	});
	tokio::select! {
		_ = gone => {}
		_ = stopped.changed() => {}
	}
}
