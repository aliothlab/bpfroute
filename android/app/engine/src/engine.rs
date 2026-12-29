// SPDX-License-Identifier: GPL-2.0-or-later
//! Takes each packet of the interface to the connection that it belongs to.

use crate::dns::Dns;
use crate::journal::{Health, Journal, Protocol, Why};
use crate::packet::{self, Head, Kind, Parts};
use crate::policy::{Links, Policy, Route, Verdict};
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

/// Of the interface. There is no wire below it that would want smaller packets.
pub const MTU: usize = 9000;
/// The address in the VPN that the system asks for names.
pub const RESOLVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 53);
/// Each may have two descriptors, and a process on Android has 32768.
const CONNECTIONS: usize = 8192;
/// Those beyond that whose owners are asked for at the same time. The others are only refused.
const ASKED: usize = 64;
/// Packets that wait for a connection. The window is smaller.
const QUEUE: usize = 256;
/// How long to wait before the owner of a socket is asked for again.
const AGAIN: [Duration; 2] = [Duration::from_millis(50), Duration::from_millis(200)];

/// What only the system knows.
pub trait Host: Send + Sync + 'static {
	/// The uid of the socket, or -1. May take a while.
	fn owner(&self, tcp: bool, src: SocketAddr, dst: SocketAddr) -> i32;
}

/// What can change while there are connections.
#[derive(Clone)]
pub struct World {
	pub policy: Arc<Policy>,
	pub server: Option<Arc<Server>>,
	/// Who answers behind the proxy.
	pub remote: SocketAddr,
	/// Goes up when the phone changes to another network.
	pub network: u64,
	pub links: Arc<Links>,
}

pub struct Engine {
	host: Arc<dyn Host>,
	pub journal: Arc<Journal>,
	pub world: watch::Sender<World>,
	pub dns: Dns,
	/// Dropping it ends all that belongs to the interface.
	running: Mutex<Option<watch::Sender<()>>>,
}

type Table<K> = Mutex<HashMap<K, mpsc::Sender<Bytes>>>;

/// All there is for one interface.
pub struct Tun {
	pub engine: Arc<Engine>,
	fd: AsyncFd<OwnedFd>,
	tcp: Table<(SocketAddr, SocketAddr)>,
	udp: Table<SocketAddr>,
	beyond: Arc<Semaphore>,
	stopped: watch::Receiver<()>,
}

/// A connection as the reader of the interface sees it.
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
		// there may be another one in its place by now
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
			world: watch::Sender::new(World { policy: Arc::new(Policy::closed()), server: None, remote: SocketAddr::new(Ipv4Addr::new(1, 1, 1, 1).into(), 53), network: 0, links: Arc::default() }),
			dns: Dns::default(),
			running: Mutex::default(),
		})
	}

	/// Goes on with this interface, and with no other. To be called in the runtime.
	pub fn start(self: &Arc<Self>, fd: OwnedFd) -> io::Result<()> {
		// SAFETY: it only sets a flag of a descriptor that is owned here
		unsafe {
			let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
			if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
				return Err(io::Error::last_os_error());
			}
		}
		let (stop, stopped) = watch::channel(());
		// SAFETY: an OwnedFd stays the same descriptor as long as it is there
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
		self.world.send_modify(|w| w.links = Arc::new(links));
	}

	pub fn network_changed(&self) {
		self.world.send_modify(|w| w.network += 1);
		self.dns.forget();
		self.journal.forget_server();
	}

	/// The system does not find the owner while it makes the VPN anew, or when it is too busy. So
	/// it is asked again before the owner counts as unknown.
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
		tokio::task::spawn_blocking(move || host.owner(tcp, src, dst)).await.unwrap_or(-1)
	}

	/// Finds out whether it is the server that does not answer.
	pub fn doubt(self: &Arc<Self>) {
		let engine = self.clone();
		tokio::spawn(async move {
			let world = engine.world.borrow().clone();
			let Some(server) = world.server else { return };
			let result = server.trial(world.network, &world.links).await;
			let now = engine.world.borrow().clone();
			if now.network != world.network || !now.server.is_some_and(|s| Arc::ptr_eq(&s, &server)) {
				return;
			}
			match result {
				Ok(_) => engine.journal.answered(None),
				Err(health) => engine.journal.failed(health),
			}
		});
	}

	/// A server, and what is written down about it.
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
					// lets the others run now and then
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
							// the system took the interface away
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
		// SAFETY: there is room for MTU bytes after what is initialized, which is nothing
		unsafe {
			let n = libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), MTU);
			if n < 0 {
				return Err(io::Error::last_os_error());
			}
			buf.set_len(n as usize);
			Ok(n as usize)
		}
	}

	/// Hands one packet to the system. One that it has no room for is lost, as on any other wire.
	pub fn write(&self, p: &[u8]) {
		// SAFETY: it only reads p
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
					self.beyond(Protocol::Tcp, head, p);
				}
			}
			Kind::Udp if head.dst == RESOLVER => {
				tokio::spawn(udp::query(self.clone(), head, p));
			}
			// It answers nothing else, as in tcp.rs.
			Kind::Udp if head.dst.ip() == RESOLVER.ip() => self.refuse(&head, &p),
			Kind::Udp => {
				let key = head.src;
				let Some(p) = pass(&self.udp, &key, p) else { return };
				if let Some((entry, first)) = self.open(|t| &t.udp, key) {
					_ = first.try_send(p);
					tokio::spawn(udp::run(entry, key));
				} else {
					self.beyond(Protocol::Udp, head, p);
				}
			}
			// The system knows whose TCP and UDP is, and nothing else.
			Kind::Other(n) => {
				let policy = self.engine.world.borrow().policy.clone();
				self.engine.journal.refuse(Protocol::Other(n), -1, head.dst, policy.of(-1), Some(Why::Protocol), policy.generation);
				self.refuse(&head, &p);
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

	/// Refuses what there is no room for.
	fn beyond(self: &Arc<Self>, protocol: Protocol, head: Head, p: Bytes) {
		let Ok(permit) = self.beyond.clone().try_acquire_owned() else { return self.refuse(&head, &p) };
		let tun = self.clone();
		tokio::spawn(async move {
			let uid = tun.engine.owner(protocol == Protocol::Tcp, head.src, head.dst).await;
			let policy = tun.engine.world.borrow().policy.clone();
			let verdict = policy.of(uid);
			tun.engine.journal.refuse(protocol, uid, head.dst, verdict, (verdict.route != Route::Reject).then_some(Why::Full), policy.generation);
			tun.refuse(&head, &p);
			drop(permit);
		});
	}

	/// Tells an app at once, so that it does not wait.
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

/// Gives the packet back if there is no connection for it.
fn pass<K: Eq + Hash>(table: &Table<K>, key: &K, p: Bytes) -> Option<Bytes> {
	match table.lock().unwrap().get(key) {
		None => Some(p),
		Some(queue) => match queue.try_send(p) {
			Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => None,
			Err(mpsc::error::TrySendError::Closed(p)) => Some(p),
		},
	}
}

/// Resolves when a connection with this verdict has to end.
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
