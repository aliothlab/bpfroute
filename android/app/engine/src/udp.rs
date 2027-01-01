// SPDX-License-Identifier: GPL-2.0-or-later
//! UDP traffic from one port of an app to any number of destinations.

use crate::engine::{Entry, REPEAT, RESOLVER, Tun, World, outdated};
use crate::journal::{ANSWER, HEARD, Open, Protocol};
use resolver::message;
use crate::packet::{self, Head};
use crate::policy::{Route, Verdict};
use crate::server::{Server, Session};
use bytes::Bytes;
use std::collections::HashMap;
use std::future::{Future, pending};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout};

/// Same as in the BPF programs. RFC 4787 REQ-5 requires at least this value, except for well-known
/// ports.
const IDLE: Duration = Duration::from_secs(120);
const DATAGRAM: usize = 65536;
/// A query is dropped if its owner is not found within this time. The system sends it again after 5
/// seconds.
const STALE: Duration = Duration::from_secs(2);
/// A QUIC connection without a response is considered failed if the app has sent another packet
/// after this time.
const AGAIN: Duration = Duration::from_secs(2);
/// First two bits of QUIC packets with a long and a short header, RFC 9000 17.2 and 17.3.
const QUIC_LONG: u8 = 0b11;
const QUIC_SHORT: u8 = 0b01;
/// Minimum size of a packet, because of the sample for header protection, RFC 9001 5.4.2.
const QUIC_LEAST: usize = 21;
/// Minimum size of the first packet of a client, RFC 9000 14.1.
const QUIC_FIRST: usize = 1200;
/// The error of a rejected app is sent once the app has not sent anything for this time,
const SILENCE: Duration = Duration::from_millis(100);
/// or after this time at the latest. The next call of the app returns the error: Chromium closes a
/// QUIC connection if it was receiving, but waits 10 seconds for another network if it was sending,
/// see QuicChromiumClientSession::MigrateSessionOnWriteError().
const PATIENCE: Duration = Duration::from_secs(1);

struct Place {
	used: Instant,
	/// When a response from this destination was last recorded.
	answered: Option<Instant>,
	/// Set by packets that require a response.
	quic: Option<Quic>,
	_open: Open,
}

struct Quic {
	since: Instant,
	again: bool,
	missed: bool,
}

impl Place {
	/// Time of the next event.
	fn next(&self) -> Instant {
		let idle = self.used + IDLE;
		self.quic.as_ref().filter(|_| self.answered.is_none()).and_then(Quic::due).map_or(idle, |t| t.min(idle))
	}
}

impl Quic {
	/// Detects the first packet of a client: long header, a version, and the minimum size. Servers
	/// respond to it even if they do not support the version.
	fn new(data: &[u8]) -> Option<Quic> {
		let first = data.len() >= QUIC_FIRST && data[0] >> 6 == QUIC_LONG && data[1..5] != [0; 4];
		first.then(|| Quic { since: Instant::now(), again: false, missed: false })
	}

	/// Short headers are only used after the handshake.
	fn is_set_up(data: &[u8]) -> bool {
		data.len() >= QUIC_LEAST && data[0] >> 6 == QUIC_SHORT
	}

	/// When it is considered failed without a response.
	fn due(&self) -> Option<Instant> {
		(self.again && !self.missed).then(|| self.since + ANSWER)
	}
}

/// How packets are sent.
enum Way {
	None,
	Proxy(Session),
	/// For IPv4 and IPv6.
	Direct([Option<UdpSocket>; 2]),
}

struct Port {
	uid: i32,
	verdict: Verdict,
	server: Option<Arc<Server>>,
	network: u64,
	way: Way,
	places: HashMap<SocketAddr, Place>,
}

pub async fn run(mut entry: Entry<SocketAddr>, src: SocketAddr) {
	let tun = entry.tun.clone();
	let mut port: Option<Port> = None;
	let mut old: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(pending());
	let mut buf = vec![0; DATAGRAM];
	// until when an app must send again before a missing owner is considered final
	let mut unknown: Option<Instant> = None;
	loop {
		let next = port.as_ref().map_or(unknown, |p| p.places.values().map(Place::next).min());
		tokio::select! {
			biased;
			_ = &mut old => {
				if let Some(port) = &port {
					port.end(src, entry).await;
				}
				return;
			}
			p = entry.queue.recv() => {
				let Some(p) = p else { return };
				let Some(head) = packet::read(&p) else { continue };
				if !port.as_ref().is_some_and(|port| port.places.contains_key(&head.dst)) {
					let uid = tun.engine.owner(false, src, head.dst).await;
					let world = tun.engine.world.borrow().clone();
					let verdict = world.policy.of(uid);
					if uid < 0 && port.is_none() && unknown.is_none() {
						tun.refuse(&head, &p);
						unknown = Some(Instant::now() + REPEAT);
						continue;
					}
					if let Err(why) = verdict.admits(head.dst.ip(), &world.network.links) {
						if port.is_some() {
							tun.reject(&world.policy, uid, why, &head, &p);
							continue;
						}
						// a connection that was migrated to the VPN
						if Quic::is_set_up(head.payload(&p)) {
							silence(&mut entry.queue).await;
						}
						// the app may send again as soon as it receives the error
						drop(entry);
						tun.reject(&world.policy, uid, why, &head, &p);
						return;
					}
					// the port may be used by another app now
					if port.as_ref().is_none_or(|port| port.uid != uid) {
						let new = Port::new(uid, verdict, &world);
						old = Box::pin(watch(tun.clone(), uid, verdict, new.server.clone()));
						port = Some(new);
					}
					let port = port.as_mut().expect("created above");
					let open = tun.engine.journal.begin(Protocol::Udp, uid, head.dst, port.verdict, world.policy.generation);
					let quic = if port.verdict.route == Route::Proxy { Quic::new(head.payload(&p)) } else { None };
					port.places.insert(head.dst, Place { used: Instant::now(), answered: None, quic, _open: open });
				}
				let port = port.as_mut().expect("flows only exist with a port");
				port.send(&tun, &head, &p).await;
			}
			r = receive(port.as_ref().map(|p| &p.way), &mut buf) => {
				let port = port.as_mut().expect("set above");
				match r {
					Ok((n, from)) => port.take(&tun, src, from, &buf[..n]),
					// such as an ICMP error
					Err(_) => {}
				}
			}
			_ = until(next) => {
				let Some(port) = port.as_mut() else { return };
				port.missed(&tun);
				port.places.retain(|_, p| p.used.elapsed() < IDLE);
				if port.places.is_empty() {
					return;
				}
			}
		}
	}
}

async fn watch(tun: Arc<Tun>, uid: i32, verdict: Verdict, server: Option<Arc<Server>>) {
	outdated(&tun, uid, verdict, server).await
}

async fn silence(queue: &mut mpsc::Receiver<Bytes>) {
	let last = Instant::now() + PATIENCE;
	while Instant::now() < last && timeout(SILENCE, queue.recv()).await.is_ok_and(|p| p.is_some()) {}
}

async fn until(t: Option<Instant>) {
	match t {
		Some(t) => sleep_until(t).await,
		None => pending().await,
	}
}

async fn receive(way: Option<&Way>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
	match way {
		Some(Way::Proxy(s)) => s.receive(buf).await,
		Some(Way::Direct([Some(a), Some(b)])) => {
			tokio::select! {
				r = a.readable() => r?,
				r = b.readable() => r?,
			}
			match a.try_recv_from(buf) {
				Err(e) if e.kind() == io::ErrorKind::WouldBlock => b.try_recv_from(buf),
				r => r,
			}
		}
		Some(Way::Direct([Some(s), None] | [None, Some(s)])) => s.recv_from(buf).await,
		_ => pending().await,
	}
}

impl Port {
	fn new(uid: i32, verdict: Verdict, world: &World) -> Port {
		let server = if verdict.route == Route::Proxy { world.server.clone() } else { None };
		Port { uid, verdict, server, network: world.network.number, way: Way::None, places: HashMap::new() }
	}

	async fn send(&mut self, tun: &Tun, head: &Head, p: &[u8]) {
		if let Some(place) = self.places.get_mut(&head.dst) {
			place.used = Instant::now();
			if let Some(quic) = &mut place.quic {
				quic.again |= quic.since.elapsed() >= AGAIN;
			}
		}
		let network = tun.engine.world.borrow().network.number;
		if network != self.network {
			self.network = network;
			// a session with the server continues, but direct sockets are bound to the previous
			// network
			self.way = match std::mem::replace(&mut self.way, Way::None) {
				Way::Proxy(s) => self.proxy(tun, Some(s)).await,
				_ => Way::None,
			};
		}
		if matches!(self.way, Way::None) {
			self.way = match self.verdict.route {
				Route::Proxy => self.proxy(tun, None).await,
				_ => Way::Direct([None, None]),
			};
		}
		let data = head.payload(p);
		let sent = match &mut self.way {
			Way::None => Err(io::ErrorKind::NetworkUnreachable.into()),
			Way::Proxy(s) => s.send(head.dst, data).await,
			Way::Direct(all) => direct(&mut all[head.dst.is_ipv6() as usize], head.dst, data).await,
		};
		// errors that prevent sending, not lost packets
		if sent.is_err_and(|e| e.kind() == io::ErrorKind::NetworkUnreachable || matches!(e.raw_os_error(), Some(libc::EMSGSIZE | libc::EPERM))) {
			tun.refuse(head, p);
		}
	}

	async fn proxy(&self, tun: &Tun, before: Option<Session>) -> Way {
		let Some(server) = &self.server else { return Way::None };
		match Session::open(server, self.network, before).await {
			Ok(s) => Way::Proxy(s),
			Err(health) => {
				tun.engine.journal.failed(health);
				Way::None
			}
		}
	}

	/// Records failures of connections without a response.
	fn missed(&mut self, tun: &Tun) {
		for (dst, place) in &mut self.places {
			if let Some(quic) = &mut place.quic
				&& place.answered.is_none()
				&& quic.due().is_some_and(|t| t <= Instant::now())
			{
				quic.missed = true;
				if tun.engine.journal.missed(self.uid, dst.ip(), quic.since.into_std()) {
					tun.engine.doubt();
				}
			}
		}
	}

	/// Sends an error for the destinations that are rejected by the new policy.
	async fn end(&self, src: SocketAddr, mut entry: Entry<SocketAddr>) {
		let tun = entry.tun.clone();
		let world = tun.engine.world.borrow().clone();
		let verdict = world.policy.of(self.uid);
		let refused: Vec<_> = self.places.keys().filter(|dst| verdict.admits(dst.ip(), &world.network.links).is_err()).collect();
		if refused.is_empty() || tun.is_over() {
			return;
		}
		silence(&mut entry.queue).await;
		// the app may send again as soon as it receives the error
		drop(entry);
		for &dst in refused {
			let p = packet::datagram(src, dst, &[]);
			let head = packet::read(&p).expect("a whole datagram");
			tun.refuse(&head, &p);
		}
	}

	fn take(&mut self, tun: &Tun, src: SocketAddr, from: SocketAddr, data: &[u8]) {
		if from.is_ipv4() != src.is_ipv4() {
			return;
		}
		if let Some(place) = self.places.get_mut(&from) {
			place.used = Instant::now();
			let news = place.answered.is_none_or(|t| place.quic.is_some() && t.elapsed() >= HEARD);
			if news && self.verdict.route == Route::Proxy {
				place.answered = Some(Instant::now());
				tun.engine.journal.answered(place.quic.is_some().then_some(self.uid));
			}
		}
		if from.port() == RESOLVER.port() {
			tun.engine.dns.overhear(&tun.engine, self.uid, data);
		}
		tun.write(&packet::datagram(from, src, data));
	}
}

async fn direct(socket: &mut Option<UdpSocket>, to: SocketAddr, data: &[u8]) -> io::Result<()> {
	if socket.is_none() {
		let any: IpAddr = if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
		*socket = Some(UdpSocket::bind((any, 0)).await?);
	}
	socket.as_ref().expect("created above").send_to(data, to).await?;
	Ok(())
}

/// A query to the resolver in the VPN.
pub async fn query(tun: Arc<Tun>, head: Head, p: Bytes) {
	let q = head.payload(&p);
	if message::question(q).is_none() {
		return;
	}
	// Otherwise queries that arrive faster than their owners are found would wait longer and longer.
	let Ok(uid) = timeout(STALE, tun.engine.owner(false, head.src, head.dst)).await else { return };
	if let Some(a) = tun.engine.dns.answer(&tun.engine, uid, q, false).await {
		tun.write(&packet::datagram(head.dst, head.src, &a));
	}
}
