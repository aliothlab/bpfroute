// SPDX-License-Identifier: GPL-2.0-or-later
//! One TCP connection of an app. The app's side of it ends here, and what it says goes on in
//! another connection: to the server, or to where the app wants to go.

use crate::dns;
use crate::engine::{Entry, MTU, RESOLVER, Tun, outdated};
use crate::journal::{HEARD, Protocol};
use crate::packet::Head;
use crate::policy::{Route, Verdict};
use crate::server::random;
use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant as Time, Sleep, sleep_until, timeout};

const BUFFER: usize = 128 * 1024;
/// The most that goes to the server at once.
const CHUNK: usize = 32 * 1024;
/// Packets that are taken in before anything is answered.
const BATCH: usize = 32;
const CONNECT: Duration = Duration::from_secs(30);
/// By then the system has sent its first packet again. RFC 6298 has it wait for a second.
pub const REPEAT: Duration = Duration::from_secs(3);
/// The first words of the app go to the server together with the request, if they come soon.
const FIRST_WORDS: Duration = Duration::from_millis(100);
/// A request without an answer for so long is a miss.
const ANSWER: Duration = Duration::from_secs(10);
/// One side has said everything, and for so long nothing comes from the other.
const HALF_CLOSED: Duration = Duration::from_secs(120);
/// The system does not take what is sent to it, which it does at once if it is there.
const LOST: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(60);

pub trait Stream: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> Stream for T {}

pub async fn run(mut entry: Entry<(SocketAddr, SocketAddr)>, head: Head, syn: Bytes) {
	let tun = entry.tun.clone();
	let engine = &tun.engine;
	let mut uid = engine.owner(true, head.src, head.dst).await;
	if uid < 0 {
		// A socket that was closed at once has no owner any more, and nobody waits for it. One that is there says it again.
		if !matches!(timeout(REPEAT, entry.queue.recv()).await, Ok(Some(_))) {
			return;
		}
		uid = engine.owner(true, head.src, head.dst).await;
	}
	let world = engine.world.borrow().clone();
	let verdict = world.policy.of(uid);
	if head.dst.ip() == RESOLVER.ip() {
		// Port 853 is refused as well, so that the system asks in a way that says who wants to know.
		if head.dst.port() != RESOLVER.port() {
			return tun.refuse(&head, &syn);
		}
		let (ours, theirs) = tokio::io::duplex(8192);
		tokio::spawn(dns::serve(tun.engine.clone(), uid, theirs));
		return talk(&mut entry, head, syn, Box::pin(ours), None, verdict, None).await;
	}
	let why = verdict.bars(head.dst.ip(), &world.links);
	if verdict.route == Route::Reject || why.is_some() {
		engine.journal.refuse(Protocol::Tcp, uid, head.dst, verdict, why, world.policy.generation);
		return tun.refuse(&head, &syn);
	}
	let _open = engine.journal.begin(Protocol::Tcp, uid, head.dst, verdict, world.policy.generation);
	let server = if verdict.route == Route::Proxy { world.server.clone() } else { None };
	let connect = async {
		if verdict.route == Route::Direct {
			let s = timeout(CONNECT, TcpStream::connect(head.dst)).await.ok()?.ok()?;
			_ = s.set_nodelay(true);
			return Some(Box::pin(s) as Pin<Box<dyn Stream>>);
		}
		let s = engine.note(server.as_ref()?.connect(world.network, &world.links, head.dst).await)?;
		Some(Box::pin(s) as Pin<Box<dyn Stream>>)
	};
	let outdated = outdated(&tun, uid, verdict, server.clone());
	let remote = tokio::select! {
		remote = connect => remote,
		_ = gone(&mut entry.queue) => return,
		_ = outdated => None,
	};
	let Some(remote) = remote else { return tun.refuse(&head, &syn) };
	talk(&mut entry, head, syn, remote, Some(uid), verdict, server).await;
}

/// The app gives up before there is a connection. Until then it only says again that it wants one.
async fn gone(queue: &mut mpsc::Receiver<Bytes>) {
	while let Some(p) = queue.recv().await {
		if crate::packet::read(&p).is_some_and(|h| matches!(h.kind, crate::packet::Kind::Tcp { rst: true, .. })) {
			return;
		}
	}
}

/// Goes on until both sides have finished. `uid` is None for what is not written down.
async fn talk(
	entry: &mut Entry<(SocketAddr, SocketAddr)>,
	head: Head,
	syn: Bytes,
	remote: Pin<Box<dyn Stream>>,
	uid: Option<i32>,
	verdict: Verdict,
	server: Option<Arc<crate::server::Server>>,
) {
	let tun = entry.tun.clone();
	let proxied = server.is_some();
	let mut end = End::new(&tun, head.dst, syn);
	let mut relay = Relay {
		end: &mut end,
		queue: &mut entry.queue,
		remote,
		head: proxied,
		first_words: Box::pin(sleep_until(Time::now() + FIRST_WORDS)),
		writing: None,
		shut: false,
		read_all: false,
		moved: Time::now(),
		answer: Answer::None,
		heard: None,
		timer: Box::pin(sleep_until(Time::now())),
		notes: uid.filter(|_| proxied).map(|uid| Notes { tun: &tun, uid, dst: head.dst.ip() }),
	};
	{
		let mut outdated = pin!(outdated(&tun, uid.unwrap_or(-1), verdict, server));
		let watched = uid.is_some();
		poll_fn(|cx| {
			if watched && outdated.as_mut().poll(cx).is_ready() {
				return Poll::Ready(());
			}
			relay.poll(cx)
		})
		.await;
	}
	relay.ended();
	drop(relay);
	end.reset();
}

struct Notes<'a> {
	tun: &'a Tun,
	uid: i32,
	dst: IpAddr,
}

/// Whether the other end has said something since the app did.
#[derive(Clone, Copy, PartialEq)]
enum Answer {
	None,
	Expected(Time),
	/// It came, or it was already counted that it did not.
	Settled,
}

struct Relay<'a, 't> {
	end: &'a mut End<'t>,
	queue: &'a mut mpsc::Receiver<Bytes>,
	remote: Pin<Box<dyn Stream>>,
	/// The server still has to be told where to go.
	head: bool,
	first_words: Pin<Box<Sleep>>,
	/// As much of the app's data is being written, and has to be offered again.
	writing: Option<usize>,
	shut: bool,
	read_all: bool,
	moved: Time,
	answer: Answer,
	heard: Option<Time>,
	timer: Pin<Box<Sleep>>,
	notes: Option<Notes<'a>>,
}

impl Relay<'_, '_> {
	/// Ready when the connection is over, in whatever way.
	fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
		loop {
			while self.end.port.waiting.len() < BATCH {
				match self.queue.poll_recv(cx) {
					Poll::Ready(Some(p)) => self.end.port.waiting.push_back(p),
					Poll::Ready(None) => return Poll::Ready(()),
					Poll::Pending => break,
				}
			}
			self.end.poll();
			if self.end.over() {
				return Poll::Ready(());
			}
			let there = self.to_remote(cx);
			let back = self.to_app(cx);
			match (there, back) {
				(Err(_), _) | (_, Err(_)) => return Poll::Ready(()),
				(Ok(false), Ok(false)) => {}
				_ => {
					self.moved = Time::now();
					continue;
				}
			}
			if !self.end.port.waiting.is_empty() {
				continue;
			}
			ready!(self.wait(cx));
			if self.dead() {
				return Poll::Ready(());
			}
		}
	}

	/// Whether something was moved.
	fn to_remote(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
		let mut moved = false;
		loop {
			let Relay { end, remote, writing, head, first_words, .. } = &mut *self;
			let socket = end.socket();
			let wrote = if socket.can_recv() {
				// what is not taken now is offered again with the same length, as the stream wants it
				let result = socket.recv(|data| {
					let len = writing.unwrap_or(data.len().min(CHUNK));
					match remote.as_mut().poll_write(cx, &data[..len]) {
						Poll::Ready(Ok(n)) => (n, Poll::Ready(Ok(n))),
						Poll::Ready(Err(e)) => (0, Poll::Ready(Err(e))),
						Poll::Pending => {
							*writing = Some(len);
							(0, Poll::Pending)
						}
					}
				});
				result.unwrap_or(Poll::Pending)
			} else if *head && (*writing == Some(0) || end.finished() || first_words.as_mut().poll(cx).is_ready()) {
				*writing = Some(0);
				remote.as_mut().poll_write(cx, &[])
			} else {
				break;
			};
			match wrote {
				Poll::Pending => return Ok(moved),
				Poll::Ready(result) => {
					let n = result?;
					if n == 0 && !self.head {
						return Err(io::ErrorKind::WriteZero.into());
					}
					self.writing = None;
					self.head = false;
					moved = true;
					if n > 0 && self.answer == Answer::None {
						self.answer = Answer::Expected(Time::now() + ANSWER);
					}
				}
			}
		}
		if self.end.finished() && !self.shut {
			if let Poll::Ready(result) = self.remote.as_mut().poll_shutdown(cx) {
				result?;
				self.shut = true;
				moved = true;
			}
		} else if let Poll::Ready(result) = self.remote.as_mut().poll_flush(cx) {
			result?;
		}
		Ok(moved)
	}

	fn to_app(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
		let mut moved = false;
		while !self.read_all && self.end.socket().can_send() {
			let remote = &mut self.remote;
			let result = self.end.socket().send(|space| {
				let mut buf = ReadBuf::new(space);
				match remote.as_mut().poll_read(cx, &mut buf) {
					Poll::Ready(Ok(())) => (buf.filled().len(), Poll::Ready(Ok(buf.filled().len()))),
					Poll::Ready(Err(e)) => (0, Poll::Ready(Err(e))),
					Poll::Pending => (0, Poll::Pending),
				}
			});
			match result {
				Ok(Poll::Ready(result)) => {
					moved = true;
					if result? > 0 {
						self.answered();
					} else {
						self.read_all = true;
						self.end.socket().close();
					}
				}
				_ => break,
			}
		}
		if moved {
			self.end.poll();
		}
		Ok(moved)
	}

	fn answered(&mut self) {
		self.answer = Answer::Settled;
		if let Some(n) = &self.notes
			&& self.heard.is_none_or(|t| t.elapsed() >= HEARD)
		{
			n.tun.engine.journal.answered(Some(n.uid));
			self.heard = Some(Time::now());
		}
	}

	fn missed(&mut self) {
		if let Answer::Expected(until) = self.answer
			&& let Some(n) = &self.notes
			&& n.tun.engine.journal.missed(n.uid, n.dst, (until - ANSWER).into_std())
		{
			n.tun.engine.doubt();
		}
		self.answer = Answer::Settled;
	}

	/// It is over: what the app said and nobody answered counts as well.
	fn ended(&mut self) {
		if matches!(self.answer, Answer::Expected(_)) && (self.read_all || self.end.finished() || self.end.over()) {
			self.missed();
		}
	}

	/// Pending until the first of the times that matter now has come.
	fn wait(&mut self, cx: &mut Context<'_>) -> Poll<()> {
		loop {
			let now = Time::now();
			if let Answer::Expected(t) = self.answer
				&& t <= now
			{
				self.missed();
			}
			let mut next = self.end.next().map(|d| now + d);
			let mut sooner = |t: Time| next = Some(next.map_or(t, |n| n.min(t)));
			if let Answer::Expected(t) = self.answer {
				sooner(t);
			}
			if self.shut || self.read_all {
				sooner(self.moved + HALF_CLOSED);
			}
			let Some(next) = next else { return Poll::Pending };
			if next <= now {
				return Poll::Ready(());
			}
			if self.timer.deadline() != next {
				self.timer.as_mut().reset(next);
			}
			ready!(self.timer.as_mut().poll(cx));
		}
	}

	fn dead(&self) -> bool {
		(self.shut || self.read_all) && self.moved.elapsed() >= HALF_CLOSED
	}
}

/// The app's connection, up to here.
struct End<'a> {
	port: Port<'a>,
	interface: Interface,
	sockets: SocketSet<'a>,
	handle: smoltcp::iface::SocketHandle,
	epoch: Time,
}

impl<'a> End<'a> {
	fn new(tun: &'a Tun, dst: SocketAddr, syn: Bytes) -> End<'a> {
		let mut port = Port { tun, waiting: VecDeque::from([syn]) };
		let mut config = Config::new(HardwareAddress::Ip);
		config.random_seed = random();
		let mut interface = Interface::new(config, &mut port, Instant::ZERO);
		let ip = IpAddress::from(dst.ip());
		interface.update_ip_addrs(|all| {
			let len = if dst.is_ipv4() { 32 } else { 128 };
			_ = all.push(IpCidr::new(ip, len));
		});
		// Everybody is behind the interface; it does not matter by whom.
		_ = match dst.ip() {
			IpAddr::V4(a) => interface.routes_mut().add_default_ipv4_route(a).map(|_| ()),
			IpAddr::V6(a) => interface.routes_mut().add_default_ipv6_route(a).map(|_| ()),
		};
		let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; BUFFER]), tcp::SocketBuffer::new(vec![0; BUFFER]));
		socket.set_nagle_enabled(false);
		socket.set_timeout(Some(LOST));
		socket.listen(IpListenEndpoint { addr: Some(ip), port: dst.port() }).expect("the socket is new and the port is not 0");
		let mut sockets = SocketSet::new(Vec::with_capacity(1));
		let handle = sockets.add(socket);
		End { port, interface, sockets, handle, epoch: Time::now() }
	}

	fn now(&self) -> Instant {
		Instant::from_micros(self.epoch.elapsed().as_micros() as i64)
	}

	fn socket(&mut self) -> &mut tcp::Socket<'a> {
		self.sockets.get_mut(self.handle)
	}

	/// Takes in the packets that wait, and sends what there is to send.
	fn poll(&mut self) {
		let now = self.now();
		self.interface.poll(now, &mut self.port, &mut self.sockets);
	}

	fn next(&mut self) -> Option<Duration> {
		let now = self.now();
		self.interface.poll_delay(now, &self.sockets).map(Duration::from)
	}

	/// The app has said everything, and all of it was taken.
	fn finished(&mut self) -> bool {
		let s = self.socket();
		!s.may_recv() && !matches!(s.state(), tcp::State::Listen | tcp::State::SynReceived)
	}

	fn over(&mut self) -> bool {
		// The last ACK of the app is not lost on the way.
		matches!(self.socket().state(), tcp::State::Closed | tcp::State::TimeWait | tcp::State::Listen)
	}

	/// Tells the app that there is no connection any more, unless it knows.
	fn reset(&mut self) {
		if !self.over() {
			self.socket().abort();
			self.poll();
		}
	}
}

struct Port<'a> {
	tun: &'a Tun,
	waiting: VecDeque<Bytes>,
}

struct Received(Bytes);
struct Sending<'a>(&'a Tun);

impl Device for Port<'_> {
	type RxToken<'b>
		= Received
	where
		Self: 'b;
	type TxToken<'b>
		= Sending<'b>
	where
		Self: 'b;

	fn receive(&mut self, _: Instant) -> Option<(Received, Sending<'_>)> {
		Some((Received(self.waiting.pop_front()?), Sending(self.tun)))
	}

	fn transmit(&mut self, _: Instant) -> Option<Sending<'_>> {
		Some(Sending(self.tun))
	}

	fn capabilities(&self) -> DeviceCapabilities {
		let mut c = DeviceCapabilities::default();
		c.medium = Medium::Ip;
		c.max_transmission_unit = MTU;
		// What comes from the system was never on a wire.
		c.checksum = ChecksumCapabilities::ignored();
		c.checksum.ipv4 = Checksum::Tx;
		c.checksum.tcp = Checksum::Tx;
		c
	}
}

impl smoltcp::phy::RxToken for Received {
	fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
		f(&self.0)
	}
}

impl smoltcp::phy::TxToken for Sending<'_> {
	fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
		thread_local!(static PACKET: RefCell<Vec<u8>> = RefCell::new(vec![0; MTU]));
		PACKET.with_borrow_mut(|p| {
			let r = f(&mut p[..len]);
			self.0.write(&p[..len]);
			r
		})
	}
}
