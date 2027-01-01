// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests the engine between two network namespaces, with a real interface, the TCP implementation
//! of Linux, and shadowsocks-rust as the server. Requires root.
//!
//! The first namespace contains the engine, the server, and all destinations on lo. The second one
//! contains the interface with the default route, like a VPN, and the sockets of the apps. An app
//! is identified by the source port.

use engine::engine::{Engine, Host, RESOLVER};
use engine::policy::{Links, Network, Policy};
use engine::server::Server;
use resolver::Via;
use serde_json::Value;
use shadowsocks_service::config::{Config, ConfigType, ServerInstanceConfig};
use shadowsocks_service::shadowsocks::config::{Mode, ServerConfig};
use shadowsocks_service::shadowsocks::crypto::CipherKind;
use std::io::{ErrorKind, Read, Write};
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const OTHER_KEY: &str = "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const V4: &str = "203.0.113.1";
const V6: &str = "2001:db8::7";
/// Some build environments do not support IPv6, unlike phones.
static FAMILIES: LazyLock<&[&str]> = LazyLock::new(|| if UdpSocket::bind("[::]:0").is_ok() { &[V4, V6] } else { &[V4] });
const SERVER: u16 = 8388;
const TCP_ONLY: u16 = 8389;
/// Accepts connections and never responds.
const MUTE: u16 = 8390;
const ECHO: u16 = 7001;
const GREETS: u16 = 7002;
const SOURCE: u16 = 7003;
const SINK: u16 = 7004;
const SILENT: u16 = 7005;
/// Closes connections after [`IDLE`].
const TIRED: u16 = 7006;
/// Sends data after a second.
const SLOW: u16 = 7007;
const CLOSED: u16 = 7009;
/// Longer than the timeout for data that is not acknowledged by the app.
const IDLE: Duration = Duration::from_secs(62);
/// A private address. No other interface has this network here.
const LAN: &str = "192.168.77.1";

/// UIDs of the apps: the source port divided by 1000.
const PROXIED: u16 = 20;
const DIRECT: u16 = 21;
const BLOCKED: u16 = 22;
const PROXIED_TOO: u16 = 23;
/// The owner is only found after several attempts.
const LATE: u16 = 28;
const NOBODY: u16 = 29;
const POLICY: &str = r#"{"gen":5,"default":["proxy",9],"apps":{"10021":["direct",2],"10022":["reject",1]}}"#;

struct Ports;

/// Number of failed attempts to find the owner of [`LATE`].
static NOT_YET: AtomicUsize = AtomicUsize::new(0);

/// Duration of an owner lookup. The system handles one at a time.
static LOOKUP: Mutex<Duration> = Mutex::new(Duration::ZERO);

impl Host for Ports {
	fn owner(&self, _: bool, src: SocketAddr, _: SocketAddr) -> i32 {
		sleep(*LOOKUP.lock().unwrap());
		match src.port() / 1000 {
			NOBODY => -1,
			LATE if NOT_YET.try_update(SeqCst, SeqCst, |n| n.checked_sub(1)).is_ok() => -1,
			n @ 20..=28 => 10000 + n as i32,
			n => panic!("unexpected source port: {n}"),
		}
	}
}

fn check(ok: libc::c_int) -> libc::c_int {
	assert!(ok >= 0, "{}", std::io::Error::last_os_error());
	ok
}

fn sockaddr(a: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
	unsafe {
		let mut s: libc::sockaddr_storage = zeroed();
		match a {
			SocketAddr::V4(a) => {
				let p = &mut *(&raw mut s).cast::<libc::sockaddr_in>();
				p.sin_family = libc::AF_INET as _;
				p.sin_port = a.port().to_be();
				p.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
				(s, size_of::<libc::sockaddr_in>() as _)
			}
			SocketAddr::V6(a) => {
				let p = &mut *(&raw mut s).cast::<libc::sockaddr_in6>();
				p.sin6_family = libc::AF_INET6 as _;
				p.sin6_port = a.port().to_be();
				p.sin6_addr.s6_addr = a.ip().octets();
				(s, size_of::<libc::sockaddr_in6>() as _)
			}
		}
	}
}

#[repr(C)]
struct In6Ifreq {
	addr: [u8; 16],
	len: u32,
	index: i32,
}

/// linux/ipv6_route.h
#[repr(C)]
struct In6Rtmsg {
	addresses: [[u8; 16]; 3],
	kind: u32,
	lengths: [u16; 2],
	metric: u32,
	info: libc::c_ulong,
	flags: u32,
	index: i32,
}

/// Adds the addresses to an interface and sets it up.
fn configure(name: &str, v4: &[(&str, u8)], v6: &[&str], default: bool) {
	unsafe {
		let s4 = check(libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0));
		let s6 = libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0);
		let mut r: libc::ifreq = zeroed();
		let named = |r: &mut libc::ifreq, name: &str| {
			*r = zeroed();
			for (to, c) in r.ifr_name.iter_mut().zip(name.bytes()) {
				*to = c as _;
			}
		};
		for (i, (a, len)) in v4.iter().enumerate() {
			named(&mut r, &if i == 0 { name.to_string() } else { format!("{name}:{i}") });
			let (s, _) = sockaddr(format!("{a}:0").parse().unwrap());
			r.ifr_ifru.ifru_addr = *(&raw const s).cast();
			check(libc::ioctl(s4, libc::SIOCSIFADDR as _, &r));
			let mask = std::net::Ipv4Addr::from(u32::MAX << (32 - len));
			let (s, _) = sockaddr((mask, 0).into());
			r.ifr_ifru.ifru_addr = *(&raw const s).cast();
			check(libc::ioctl(s4, libc::SIOCSIFNETMASK as _, &r));
		}
		named(&mut r, name);
		r.ifr_ifru.ifru_mtu = if default { 9000 } else { 65536 };
		check(libc::ioctl(s4, libc::SIOCSIFMTU as _, &r));
		check(libc::ioctl(s4, libc::SIOCGIFFLAGS as _, &r));
		r.ifr_ifru.ifru_flags |= libc::IFF_UP as i16;
		check(libc::ioctl(s4, libc::SIOCSIFFLAGS as _, &r));
		check(libc::ioctl(s4, libc::SIOCGIFINDEX as _, &r));
		let index = r.ifr_ifru.ifru_ifindex;
		for a in v6.iter().filter(|_| s6 >= 0) {
			let a = In6Ifreq { addr: a.parse::<std::net::Ipv6Addr>().unwrap().octets(), len: 128, index };
			check(libc::ioctl(s6, libc::SIOCSIFADDR as _, &a));
		}
		if default {
			let mut r: libc::rtentry = zeroed();
			let any = sockaddr("0.0.0.0:0".parse().unwrap()).0;
			r.rt_dst = *(&raw const any).cast();
			r.rt_genmask = r.rt_dst;
			r.rt_flags = libc::RTF_UP;
			let mut dev = std::ffi::CString::new(name).unwrap().into_bytes_with_nul();
			r.rt_dev = dev.as_mut_ptr().cast();
			check(libc::ioctl(s4, libc::SIOCADDRT as _, &r));
			let r = In6Rtmsg { metric: 1, flags: libc::RTF_UP as _, index, ..zeroed() };
			if s6 >= 0 {
				check(libc::ioctl(s6, libc::SIOCADDRT as _, &r));
			}
		}
		libc::close(s4);
		libc::close(s6);
	}
}

fn new_interface() -> OwnedFd {
	unsafe {
		let fd = check(libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC));
		let mut r: libc::ifreq = zeroed();
		for (to, c) in r.ifr_name.iter_mut().zip(b"vpn0") {
			*to = *c as _;
		}
		r.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as _;
		check(libc::ioctl(fd, libc::TUNSETIFF as _, &r));
		configure("vpn0", &[("198.18.0.1", 30)], &["fd00:0:0:18::1"], true);
		OwnedFd::from_raw_fd(fd)
	}
}

/// Sockets of the apps. Only created by the thread in the second namespace.
static NEXT: AtomicU16 = AtomicU16::new(0);

fn socket(app: u16, kind: libc::c_int, to: SocketAddr) -> std::io::Result<OwnedFd> {
	let port = app * 1000 + NEXT.fetch_add(1, SeqCst) % 1000;
	unsafe {
		let family = if to.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
		let fd = OwnedFd::from_raw_fd(check(libc::socket(family, kind | libc::SOCK_CLOEXEC, 0)));
		let one = 1i32;
		check(libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, (&raw const one).cast(), 4));
		let t = libc::timeval { tv_sec: 15, tv_usec: 0 };
		for which in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
			check(libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, which, (&raw const t).cast(), size_of::<libc::timeval>() as _));
		}
		let (a, len) = sockaddr(if to.is_ipv4() { (std::net::Ipv4Addr::UNSPECIFIED, port).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, port).into() });
		check(libc::bind(fd.as_raw_fd(), (&raw const a).cast(), len));
		let (a, len) = sockaddr(to);
		if libc::connect(fd.as_raw_fd(), (&raw const a).cast(), len) < 0 {
			return Err(std::io::Error::last_os_error());
		}
		Ok(fd)
	}
}

fn at(ip: &str, port: u16) -> SocketAddr {
	(ip.parse::<IpAddr>().unwrap(), port).into()
}

fn tcp(app: u16, to: SocketAddr) -> std::io::Result<TcpStream> {
	socket(app, libc::SOCK_STREAM, to).map(TcpStream::from)
}

fn udp(app: u16, to: SocketAddr) -> UdpSocket {
	socket(app, libc::SOCK_DGRAM, to).unwrap().into()
}

fn bytes(n: usize) -> Vec<u8> {
	(0..n).map(|i| (i * 31 + i / 251) as u8).collect()
}

/// Destinations, reached both through the server and directly.
struct Places {
	/// Open connections to SILENT.
	silent: Arc<AtomicUsize>,
	sunk: Arc<AtomicUsize>,
	/// Number of queries received by 1.1.1.1.
	asked: Arc<AtomicUsize>,
}

fn listen(port: u16, serve: impl Fn(TcpStream) + Send + Sync + 'static) {
	let serve = Arc::new(serve);
	for &ip in FAMILIES.iter().chain(&["203.0.113.3", LAN]) {
		let l = TcpListener::bind(at(ip, port)).unwrap();
		let serve = serve.clone();
		spawn(move || {
			for s in l.incoming().flatten() {
				let serve = serve.clone();
				spawn(move || serve(s));
			}
		});
	}
}

fn copy(mut s: TcpStream) {
	let mut b = vec![0; 65536];
	while let Ok(n @ 1..) = s.read(&mut b) {
		if s.write_all(&b[..n]).is_err() {
			return;
		}
	}
	_ = s.shutdown(Shutdown::Write);
}

fn places() -> Places {
	let p = Places { silent: Arc::default(), sunk: Arc::default(), asked: Arc::default() };
	listen(ECHO, copy);
	listen(GREETS, |mut s| {
		s.write_all(b"hello, who is there?\n").unwrap();
		copy(s);
	});
	listen(SOURCE, |mut s| {
		let b = bytes(1 << 20);
		let mut n = [0; 1];
		s.read_exact(&mut n).unwrap();
		for _ in 0..n[0] {
			if s.write_all(&b).is_err() {
				return;
			}
		}
	});
	let sunk = p.sunk.clone();
	listen(SINK, move |mut s| {
		let mut b = vec![0; 65536];
		let mut all = 0;
		while let Ok(n @ 1..) = s.read(&mut b) {
			all += n;
		}
		sunk.store(all, SeqCst);
		_ = s.write_all(b"done");
	});
	for port in [SILENT, SLOW] {
		let silent = p.silent.clone();
		listen(port, move |mut s| {
			silent.fetch_add(1, SeqCst);
			if port == SLOW {
				sleep(Duration::from_secs(1));
				s.write_all(b"x").unwrap();
			}
			let mut b = [0; 1024];
			while let Ok(1..) = s.read(&mut b) {}
			silent.fetch_sub(1, SeqCst);
		});
	}
	listen(TIRED, |_s| sleep(IDLE));
	// used by the test of the server, which accepts any response
	listen(80, |mut s| {
		let mut b = [0; 1024];
		_ = s.read(&mut b);
		_ = s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
	});
	for &ip in *FAMILIES {
		let s = UdpSocket::bind(at(ip, ECHO)).unwrap();
		spawn(move || {
			let mut b = vec![0; 65536];
			while let Ok((n, from)) = s.recv_from(&mut b) {
				if &b[..n] == b"from?" {
					s.send_to(from.to_string().as_bytes(), from).unwrap();
				} else if &b[..n] == b"others" {
					let other = UdpSocket::bind(if from.is_ipv4() { "203.0.113.2:4000" } else { "[2001:db8::7]:4000" }).unwrap();
					other.send_to(b"from another", from).unwrap();
				} else {
					s.send_to(&b[..n], from).unwrap();
				}
			}
		});
	}
	resolver("1.1.1.1:53", [192, 0, 2, 1], p.asked.clone());
	resolver("203.0.113.9:53", [192, 0, 2, 2], Arc::default());
	resolver("203.0.113.10:53", [127, 0, 0, 1], Arc::default());
	resolver("203.0.113.12:53", [192, 0, 2, 3], Arc::default());
	p
}

/// Answers all queries with the same address, and "big…" with many addresses.
fn resolver(at: &str, address: [u8; 4], asked: Arc<AtomicUsize>) {
	let answer = move |q: &[u8]| {
		let mut m = q.to_vec();
		m[2] |= 0x80;
		let n = if q[q.len() - 3] == 28 {
			0
		} else if q[13..].starts_with(b"big") {
			100
		} else {
			1
		};
		m[7] = n;
		for _ in 0..n {
			m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
			m.extend(address);
		}
		m
	};
	let s = UdpSocket::bind(at).unwrap();
	let l = TcpListener::bind(at).unwrap();
	let count = asked.clone();
	spawn(move || {
		let mut b = [0; 4096];
		while let Ok((n, from)) = s.recv_from(&mut b) {
			count.fetch_add(1, SeqCst);
			let mut m = answer(&b[..n]);
			if m.len() > 512 {
				m.truncate(n);
				m[2] |= 2;
				m[7] = 0;
			}
			s.send_to(&m, from).unwrap();
		}
	});
	spawn(move || {
		for mut s in l.incoming().flatten() {
			let mut n = [0; 2];
			while s.read_exact(&mut n).is_ok() {
				let mut q = vec![0; u16::from_be_bytes(n) as usize];
				s.read_exact(&mut q).unwrap();
				asked.fetch_add(1, SeqCst);
				let m = answer(&q);
				s.write_all(&[&(m.len() as u16).to_be_bytes(), &m[..]].concat()).unwrap();
			}
		}
	});
}

fn query(id: u16, name: &str) -> Vec<u8> {
	let mut m = [&id.to_be_bytes()[..], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]].concat();
	for label in name.split('.') {
		m.push(label.len() as u8);
		m.extend(label.bytes());
	}
	m.extend([0, 0, 1, 0, 1]);
	m
}

async fn shadowsocks() {
	let mut c = Config::new(ConfigType::Server);
	for (port, mode) in [(SERVER, Mode::TcpAndUdp), (TCP_ONLY, Mode::TcpOnly)] {
		let mut s = ServerConfig::new(at("127.0.0.1", port), KEY, CipherKind::AEAD2022_BLAKE3_AES_256_GCM).unwrap();
		s.set_mode(mode);
		c.server.push(ServerInstanceConfig::with_server_config(s));
	}
	shadowsocks_service::server::run(c).await.unwrap();
}

struct Test {
	engine: Arc<Engine>,
	runtime: tokio::runtime::Runtime,
	places: Places,
}

impl Test {
	fn server(&self, port: u16, key: &str) {
		self.engine.set_server(Server::new("127.0.0.1", port, key, Via::default()));
	}

	fn state(&self) -> Value {
		serde_json::from_str(&self.engine.journal.state()).unwrap()
	}

	fn wait_for(&self, what: &str, ok: impl Fn(&Value) -> bool) {
		let until = Instant::now() + Duration::from_secs(20);
		while !ok(&self.state()) {
			assert!(Instant::now() < until, "{what}: {}", self.state());
			sleep(Duration::from_millis(20));
		}
	}

	fn lines(&self) -> Vec<Value> {
		let journal = self.engine.journal.clone();
		self.runtime.block_on(async move {
			let (to, mut from) = tokio::sync::mpsc::channel(1);
			let text = tokio::select! {
				() = journal.follow(to) => unreachable!(),
				text = from.recv() => String::from_utf8(text.unwrap()).unwrap(),
			};
			text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
		})
	}

	fn refused(&self) -> Vec<Value> {
		self.lines().into_iter().filter(|l| l["t"] == "refused").collect()
	}

	fn ask(&self, app: u16, name: &str) -> Option<Vec<u8>> {
		let s = udp(app, RESOLVER);
		let q = query(77, name);
		s.send(&q).unwrap();
		let mut b = [0; 4096];
		let n = s.recv(&mut b).ok()?;
		assert_eq!(b[..2], q[..2]);
		Some(b[..n].to_vec())
	}
}

fn echo(mut s: TcpStream, data: &[u8]) {
	let mut w = s.try_clone().unwrap();
	std::thread::scope(|scope| {
		scope.spawn(move || {
			w.write_all(data).unwrap();
			w.shutdown(Shutdown::Write).unwrap();
		});
		let mut got = Vec::new();
		s.read_to_end(&mut got).unwrap();
		assert!(got == data, "{} of {}", got.len(), data.len());
	});
}

fn tcp_in_both_directions(_: &Test) {
	for app in [PROXIED, DIRECT] {
		for &ip in *FAMILIES {
			for n in [0, 1, 1000, 8940, 8941, 70_000, 3_000_000] {
				echo(tcp(app, at(ip, ECHO)).unwrap(), &bytes(n));
			}
		}
	}
}

fn the_destination_sends_first(_: &Test) {
	for app in [PROXIED, DIRECT] {
		let mut s = tcp(app, at(V4, GREETS)).unwrap();
		let mut b = [0; 21];
		s.read_exact(&mut b).unwrap();
		assert_eq!(&b, b"hello, who is there?\n");
		echo(s, b"it is me");
	}
}

fn connections_can_be_half_closed(t: &Test) {
	for app in [PROXIED, DIRECT] {
		// half-closed by the app before the response
		let mut s = tcp(app, at(V4, SINK)).unwrap();
		s.write_all(&bytes(5_000_000)).unwrap();
		s.shutdown(Shutdown::Write).unwrap();
		let mut b = String::new();
		s.read_to_string(&mut b).unwrap();
		assert_eq!((b.as_str(), t.places.sunk.load(SeqCst)), ("done", 5_000_000));
		// closed by the destination
		let mut s = tcp(app, at(V4, SOURCE)).unwrap();
		s.write_all(&[2]).unwrap();
		let mut b = Vec::new();
		s.read_to_end(&mut b).unwrap();
		assert_eq!(b.len(), 2 << 20);
	}
}

/// Makes the system ignore all packets for the socket, as if it no longer existed.
fn lose(s: &TcpStream) {
	let mut none = libc::sock_filter { code: (libc::BPF_RET | libc::BPF_K) as _, jt: 0, jf: 0, k: 0 };
	let f = libc::sock_fprog { len: 1, filter: &mut none };
	unsafe { check(libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, (&raw const f).cast(), size_of_val(&f) as _)) };
}

fn only_lost_connections_time_out(t: &Test) {
	let before = t.places.silent.load(SeqCst);
	let apps = [PROXIED, DIRECT];
	let open = |port| apps.iter().flat_map(|&app| FAMILIES.iter().map(move |ip| tcp(app, at(ip, port)).unwrap())).collect::<Vec<_>>();
	let (idle, closed, lost) = (open(ECHO), open(TIRED), open(SLOW));
	lost.iter().for_each(lose);
	wait(|| t.places.silent.load(SeqCst) == before + lost.len());
	for mut s in closed {
		s.set_read_timeout(Some(2 * IDLE)).unwrap();
		// FIN, not RST
		assert_eq!(s.read(&mut [0; 9]).unwrap(), 0);
	}
	wait(|| t.places.silent.load(SeqCst) == before);
	for s in idle {
		echo(s, &bytes(1000));
	}
}

fn a_slow_reader_receives_all_data(_: &Test) {
	let mut s = tcp(PROXIED, at(V4, SOURCE)).unwrap();
	s.write_all(&[8]).unwrap();
	let part = bytes(1 << 20);
	let mut b = vec![0; 1 << 20];
	for i in 0..8 {
		if i < 3 {
			sleep(Duration::from_millis(400));
		}
		s.read_exact(&mut b).unwrap();
		assert!(b == part);
	}
}

fn concurrent_connections(_: &Test) {
	let all: Vec<_> = (0..300).map(|i| (i, tcp(if i % 3 == 0 { DIRECT } else { PROXIED }, at(FAMILIES[i % FAMILIES.len()], ECHO)).unwrap())).collect();
	std::thread::scope(|scope| {
		for (i, s) in all {
			scope.spawn(move || echo(s, &bytes(1000 + i * 100)));
		}
	});
}

fn rejected_connections_fail_immediately(t: &Test) {
	for &ip in *FAMILIES {
		let began = Instant::now();
		assert_eq!(tcp(BLOCKED, at(ip, ECHO)).unwrap_err().kind(), ErrorKind::ConnectionRefused);
		let s = udp(BLOCKED, at(ip, ECHO));
		s.send(b"x").unwrap();
		assert_eq!(s.recv(&mut [0; 9]).unwrap_err().kind(), ErrorKind::ConnectionRefused);
		assert!(began.elapsed() < Duration::from_secs(1));
		// immediately after the previous error, too
		for _ in 0..100 {
			s.send(b"x").unwrap();
			assert_eq!(s.recv(&mut [0; 9]).unwrap_err().kind(), ErrorKind::ConnectionRefused);
		}
	}
	let refused = t.refused();
	assert_eq!(refused.len(), 2 * FAMILIES.len());
	assert_eq!((&refused[0]["uid"], &refused[0]["rule"], &refused[0]["gen"]), (&10022.into(), &1.into(), &5.into()));
}

/// Chromium migrates its connections when an app is added to the VPN.
fn a_rejected_quic_connection_receives_the_error_while_idle(_: &Test) {
	for &ip in *FAMILIES {
		let s = udp(BLOCKED, at(ip, ECHO));
		send_in_bursts(&[&s], &[0x40; 40]);
		assert_eq!(s.recv(&mut [0; 9]).unwrap_err().kind(), ErrorKind::ConnectionRefused);
	}
}

/// None of these calls may return the error.
fn send_in_bursts(all: &[&UdpSocket], data: &[u8]) {
	for _ in 0..4 {
		for s in all {
			s.send(data).unwrap();
		}
		sleep(Duration::from_millis(5));
	}
}

fn unknown_owners_are_rejected(t: &Test) {
	for &ip in *FAMILIES {
		assert_eq!(tcp(NOBODY, at(ip, ECHO)).unwrap_err().kind(), ErrorKind::ConnectionRefused);
		let s = udp(NOBODY, at(ip, ECHO));
		for _ in 0..2 {
			s.send(b"x").unwrap();
			assert_eq!(s.recv(&mut [0; 9]).unwrap_err().kind(), ErrorKind::ConnectionRefused);
		}
	}
	let refused = t.refused();
	assert_eq!(refused.len(), 2 * FAMILIES.len());
	for r in refused {
		assert_eq!((&r["uid"], &r["rule"], &r["count"]), (&(-1).into(), &Value::Null, &1.into()));
	}
}

fn the_owner_lookup_is_repeated(t: &Test) {
	// the first SYN and its retransmission
	for times in [2, 4] {
		NOT_YET.store(times, SeqCst);
		echo(tcp(LATE, at(V4, ECHO)).unwrap(), b"found");
		assert_eq!(NOT_YET.load(SeqCst), 0);
		NOT_YET.store(times, SeqCst);
		let s = udp(LATE, at(V4, ECHO));
		s.send(b"x").unwrap();
		if times > 2 {
			assert_eq!(s.recv(&mut [0; 9]).unwrap_err().kind(), ErrorKind::ConnectionRefused);
			s.send(b"x").unwrap();
		}
		assert_eq!(s.recv(&mut [0; 9]).unwrap(), 1);
		assert_eq!(NOT_YET.load(SeqCst), 0);
	}
	assert_eq!(t.refused().len(), 0);
}

fn closed_sockets_are_not_recorded(t: &Test) {
	udp(NOBODY, at(V4, ECHO)).send(b"x").unwrap();
	// closed before the connection is established
	assert_eq!(socket(NOBODY, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, at(V4, ECHO)).unwrap_err().raw_os_error(), Some(libc::EINPROGRESS));
	sleep(Duration::from_secs(4));
	assert_eq!(t.refused().len(), 0);
}

fn a_closed_port_ends_the_connection(t: &Test) {
	assert_eq!(tcp(DIRECT, at(V4, CLOSED)).unwrap_err().kind(), ErrorKind::ConnectionRefused);
	// the server closes the connection without a reason
	let mut s = tcp(PROXIED, at(V4, CLOSED)).unwrap();
	s.write_all(b"x").unwrap();
	assert!(!matches!(s.read(&mut [0; 9]), Ok(1..)));
	assert_ne!(t.state()["server"], "unreachable");
}

fn connections_end_with_the_app(t: &Test) {
	let before = t.places.silent.load(SeqCst);
	for app in [PROXIED, DIRECT] {
		let mut s = tcp(app, at(V4, SILENT)).unwrap();
		s.write_all(b"x").unwrap();
		wait(|| t.places.silent.load(SeqCst) == before + 1);
		// RST instead of FIN
		let l = libc::linger { l_onoff: 1, l_linger: 0 };
		unsafe { check(libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, (&raw const l).cast(), 8)) };
		drop(s);
		wait(|| t.places.silent.load(SeqCst) == before);
	}
}

fn wait(ok: impl Fn() -> bool) {
	let until = Instant::now() + Duration::from_secs(10);
	while !ok() {
		assert!(Instant::now() < until, "timed out");
		sleep(Duration::from_millis(5));
	}
}

fn udp_in_both_directions(_: &Test) {
	for app in [PROXIED, DIRECT] {
		for &ip in *FAMILIES {
			let s = udp(app, at(ip, ECHO));
			let mut b = vec![0; 65536];
			// empty datagrams are dropped by shadowsocks-rust
			for n in [if app == DIRECT { 0 } else { 2 }, 1, 512, 1200, 1452, 4000, 8950, 8973, 30_000, 65_000] {
				s.send(&bytes(n)).unwrap();
				assert_eq!(s.recv(&mut b).unwrap_or_else(|e| panic!("{app} {n}: {e}")), n);
				assert!(b[..n] == bytes(n));
			}
			// The maximum size of a datagram, which exceeds the limit when it is encrypted.
			let most = if ip.contains(':') { 65_527 } else { 65_507 };
			s.send(&bytes(most)).unwrap();
			match app {
				DIRECT => assert_eq!(s.recv(&mut b).unwrap(), most),
				_ => assert_eq!(s.recv(&mut b).unwrap_err().kind(), ErrorKind::ConnectionRefused),
			}
		}
	}
}

fn udp_is_full_cone(_: &Test) {
	for app in [PROXIED, DIRECT] {
		let s = udp(app, at(V4, ECHO));
		unsafe {
			let none: libc::sockaddr = zeroed();
			check(libc::connect(s.as_raw_fd(), &none, 16));
		}
		s.send_to(b"others", at(V4, ECHO)).unwrap();
		let mut b = [0; 100];
		let (n, from) = s.recv_from(&mut b).unwrap();
		assert_eq!((&b[..n], from), (&b"from another"[..], at("203.0.113.2", 4000)));
	}
}

fn a_udp_session_survives_a_network_change(t: &Test) {
	let s = udp(PROXIED, at(V4, ECHO));
	let from = || {
		s.send(b"from?").unwrap();
		let mut b = [0; 100];
		let n = s.recv(&mut b).unwrap();
		String::from_utf8(b[..n].to_vec()).unwrap()
	};
	let before = from();
	t.engine.network_changed();
	assert_eq!(from(), before, "the source port of the server is unchanged");
	echo(tcp(PROXIED, at(V4, ECHO)).unwrap(), b"and TCP connects");
}

fn dns_uses_the_route_of_the_app(t: &Test) {
	let a = t.ask(PROXIED, "example.com").unwrap();
	assert_eq!(a[a.len() - 4..], [192, 0, 2, 1]);
	assert_eq!(a[a.len() - 10..a.len() - 6], [0; 4], "the TTL");
	let a = t.ask(DIRECT, "example.com").unwrap();
	assert_eq!(a[a.len() - 4..], [192, 0, 2, 2]);
	let asked = t.places.asked.load(SeqCst);
	assert!(t.ask(PROXIED_TOO, "example.com").is_some());
	assert_eq!(t.places.asked.load(SeqCst), asked, "the response was cached");
	for app in [BLOCKED, NOBODY] {
		assert_eq!(t.ask(app, "example.com").unwrap()[3] & 15, 5, "refused");
	}
	// the domain is only displayed for the app that has resolved it
	let connect = |app| _ = udp(app, at("192.0.2.1", 9)).send(b"x");
	connect(PROXIED);
	sleep(Duration::from_millis(100));
	connect(DIRECT);
	sleep(Duration::from_millis(100));
	let names: Vec<_> = t.lines().into_iter().filter(|l| l["dport"] == 9).map(|l| l["name"].clone()).collect();
	assert_eq!(names, [Value::from("example.com"), Value::Null]);
}

fn long_dns_responses_use_tcp(t: &Test) {
	for app in [PROXIED, DIRECT] {
		if app == PROXIED {
			let a = t.ask(app, "big.example.com").unwrap();
			assert!(a[2] & 2 != 0, "the response is truncated");
		}
		let mut s = tcp(app, RESOLVER).unwrap();
		for id in 0..2 {
			let q = query(id, "big.example.com");
			s.write_all(&[&(q.len() as u16).to_be_bytes(), &q[..]].concat()).unwrap();
			let mut n = [0; 2];
			s.read_exact(&mut n).unwrap();
			let mut m = vec![0; u16::from_be_bytes(n) as usize];
			s.read_exact(&mut m).unwrap();
			assert_eq!(m[..2], id.to_be_bytes());
			if app == PROXIED {
				assert_eq!(m[7], 100);
			}
		}
	}
}

fn dns_works_without_udp_support_of_the_server(t: &Test) {
	t.server(TCP_ONLY, KEY);
	let a = t.ask(PROXIED, "without-udp.example.com").unwrap();
	assert_eq!(a[a.len() - 4..], [192, 0, 2, 1]);
	assert_eq!(t.state()["server"], "ok");
	t.server(SERVER, KEY);
}

fn the_remote_resolver_can_be_changed(t: &Test) {
	let answer = |app, name| t.ask(app, name).map(|a| a[a.len() - 4..].to_vec());
	let remote = |ip: &str| t.engine.set_remote(ip.parse().unwrap());
	assert_eq!(answer(PROXIED, "remote.example.com").unwrap(), [192, 0, 2, 1]);
	remote("203.0.113.12");
	assert_eq!(answer(PROXIED, "remote.example.com").unwrap(), [192, 0, 2, 3], "the cache was cleared");
	assert_eq!(answer(DIRECT, "remote.example.com").unwrap(), [192, 0, 2, 2], "direct apps use the resolver of the network");
	t.server(TCP_ONLY, KEY);
	assert_eq!(answer(PROXIED, "remote-by-tcp.example.com").unwrap(), [192, 0, 2, 3]);
	t.server(SERVER, KEY);
	remote("203.0.113.13");
	assert_eq!(answer(PROXIED, "remote.example.com"), None, "and no other resolver is used");
	remote("1.1.1.1");
	assert_eq!(answer(PROXIED, "remote.example.com").unwrap(), [192, 0, 2, 1]);
}

fn dns_recovers_from_too_many_queries(t: &Test) {
	*LOOKUP.lock().unwrap() = Duration::from_millis(20);
	let s = udp(BLOCKED, RESOLVER);
	for id in 0..2000 {
		s.send(&query(id, "example.com")).unwrap();
		if id % 100 == 99 {
			// limited by the queue of the interface
			sleep(Duration::from_millis(5));
		}
	}
	// the system sends a query again after this time
	sleep(Duration::from_secs(5));
	let answer = t.ask(PROXIED, "example.com");
	*LOOKUP.lock().unwrap() = Duration::ZERO;
	assert!(answer.is_some());
}

fn dns_over_tls_is_only_rejected_at_the_resolver(_: &Test) {
	assert_eq!(tcp(PROXIED, (RESOLVER.ip(), 853).into()).unwrap_err().kind(), ErrorKind::ConnectionRefused);
}

fn raw(protocol: i32) -> OwnedFd {
	unsafe {
		let fd = OwnedFd::from_raw_fd(check(libc::socket(libc::AF_INET, libc::SOCK_RAW, protocol)));
		let t = libc::timeval { tv_sec: 5, tv_usec: 0 };
		check(libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const t).cast(), size_of::<libc::timeval>() as _));
		fd
	}
}

fn other_protocols_are_rejected_and_recorded(t: &Test) {
	let answers = raw(libc::IPPROTO_ICMP);
	let ping = [8u8, 0, 0xf7, 0xfe, 0, 1, 0, 0];
	for (protocol, data) in [(libc::IPPROTO_ICMP, &ping[..]), (libc::IPPROTO_GRE, &[0; 8])] {
		let (a, len) = sockaddr(at(V4, 0));
		check(unsafe { libc::sendto(raw(protocol).as_raw_fd(), data.as_ptr().cast(), 8, 0, (&raw const a).cast(), len) } as _);
		let mut b = [0u8; 1500];
		loop {
			check(unsafe { libc::recv(answers.as_raw_fd(), b.as_mut_ptr().cast(), b.len(), 0) } as _);
			// ignore errors for earlier tests
			if b[37] == protocol as u8 {
				break;
			}
		}
		assert_eq!(b[20..22], [3, 13]);
	}
	let refused: Vec<_> = t.refused().iter().map(|r| (r["proto"].clone(), r["dst"].clone(), r["uid"].clone(), r["why"].clone())).collect();
	assert_eq!(refused, ["icmp", "ip-47"].map(|p| (p.into(), V4.into(), (-1).into(), "protocol".into())));
}

fn the_local_network_uses_the_route_of_the_app(t: &Test) {
	echo(tcp(PROXIED, at(LAN, ECHO)).unwrap(), b"the one that the server is in");
	for app in [DIRECT, BLOCKED] {
		assert_eq!(tcp(app, at(LAN, ECHO)).unwrap_err().kind(), ErrorKind::ConnectionRefused);
		let s = udp(app, at(LAN, ECHO));
		s.send(b"x").unwrap();
		assert_eq!(s.recv(&mut [0; 9]).unwrap_err().kind(), ErrorKind::ConnectionRefused);
	}
	let said = |refused: Vec<Value>| refused.iter().map(|r| (r["uid"].as_i64().unwrap() as u16 - 10000, r["out"].as_i64().unwrap(), r["why"].clone())).collect::<Vec<_>>();
	assert_eq!(said(t.refused()), [(DIRECT, 0, "lan".into()), (DIRECT, 0, "lan".into()), (BLOCKED, 254, Value::Null), (BLOCKED, 254, Value::Null)]);
	t.engine.journal.clear();
	// additional prefixes of the current network
	echo(tcp(DIRECT, at(V4, ECHO)).unwrap(), b"it is not");
	t.engine.set_links(Links::parse("203.0.113.0/29 2001:db8::/64").unwrap());
	for ip in *FAMILIES {
		assert_eq!(tcp(DIRECT, at(ip, ECHO)).unwrap_err().kind(), ErrorKind::ConnectionRefused);
	}
	assert_eq!(said(t.refused()), vec![(DIRECT, 0, "lan".into()); FAMILIES.len()]);
	t.engine.set_links(Links::default());
	echo(tcp(DIRECT, at(V4, ECHO)).unwrap(), b"nor any more");
	t.engine.journal.clear();
	// multicast, link-local and broadcast addresses are never answered
	let groups: &[_] = if FAMILIES.len() > 1 { &["239.255.255.250", "169.254.7.7", "ff05::c"] } else { &["239.255.255.250", "169.254.7.7"] };
	for ip in groups {
		let s = udp(PROXIED, at(ip, 1900));
		s.send(b"x").unwrap();
		s.set_nonblocking(true).unwrap();
		sleep(Duration::from_millis(100));
		let answer = if ip.starts_with("169") { ErrorKind::ConnectionRefused } else { ErrorKind::WouldBlock };
		assert_eq!(s.recv(&mut [0; 9]).unwrap_err().kind(), answer, "{ip}");
	}
	assert_eq!(said(t.refused()), vec![(PROXIED, 1, "link".into()); groups.len()]);
}

fn the_number_of_connections_is_limited(t: &Test) {
	// Each of them occupies an entry while its owner is unknown. On a busy computer,
	// more than the limit are necessary, because some packets are lost.
	let limited = (0..40_000u16).step_by(64).any(|first| {
		for n in first..first + 64 {
			let to = at(&format!("198.51.100.{}", n % 250), 1000 + n);
			assert_eq!(socket(NOBODY, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, to).unwrap_err().raw_os_error(), Some(libc::EINPROGRESS));
		}
		// limited by the queue of the interface
		sleep(Duration::from_millis(5));
		if first < 8192 || tcp(PROXIED, at(V4, ECHO)).is_ok() {
			return false;
		}
		// the owners of some connections above the limit are still looked up
		sleep(Duration::from_millis(500));
		tcp(PROXIED, at(V4, ECHO)).is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused)
	});
	assert!(limited);
	let refused: Vec<_> = t.refused().into_iter().filter(|r| r["uid"] == 10000 + PROXIED).collect();
	assert!(!refused.is_empty() && refused.iter().all(|r| r["why"] == "full"));
	// until there are enough free entries for the next tests
	wait(|| {
		(0..10).all(|_| {
			sleep(Duration::from_millis(20));
			tcp(PROXIED, at(V4, ECHO)).is_ok()
		})
	});
}

fn only_connections_with_a_changed_route_are_closed(t: &Test) {
	let mut a = tcp(PROXIED, at(V4, GREETS)).unwrap();
	let mut b = tcp(PROXIED_TOO, at(V4, GREETS)).unwrap();
	let mut c = tcp(DIRECT, at(V4, GREETS)).unwrap();
	let datagrams = FAMILIES.iter().map(|ip| {
		let s = udp(PROXIED, at(ip, ECHO));
		s.send(b"x").unwrap();
		s.recv(&mut [0; 9]).unwrap();
		s
	});
	let datagrams: Vec<_> = datagrams.collect();
	let mut greeting = [0; 21];
	for s in [&mut a, &mut b, &mut c] {
		s.read_exact(&mut greeting).unwrap();
	}
	t.engine.set_policy(Policy::parse(r#"{"gen":6,"default":["proxy",9],"apps":{"10020":["reject",1],"10021":["direct",2]}}"#).unwrap());
	send_in_bursts(&datagrams.iter().collect::<Vec<_>>(), b"x");
	assert_eq!(a.read(&mut greeting).unwrap_err().kind(), ErrorKind::ConnectionReset);
	assert_eq!(tcp(PROXIED, at(V4, ECHO)).unwrap_err().kind(), ErrorKind::ConnectionRefused);
	for s in datagrams {
		assert_eq!(s.recv(&mut [0; 9]).unwrap_err().kind(), ErrorKind::ConnectionRefused, "before sending");
		s.send(b"x").unwrap();
		assert_eq!(s.recv(&mut [0; 9]).unwrap_err().kind(), ErrorKind::ConnectionRefused);
	}
	echo(b, b"still there");
	t.engine.set_policy(Policy::parse(POLICY).unwrap());
	t.server(SERVER, KEY);
	echo(c, b"and this one does not use the server");
	echo(tcp(PROXIED, at(V4, ECHO)).unwrap(), b"again");
}

fn an_unreachable_server(t: &Test) {
	t.server(CLOSED, KEY);
	assert_eq!(tcp(PROXIED, at(V4, ECHO)).unwrap_err().kind(), ErrorKind::ConnectionRefused);
	assert_eq!((&t.state()["server"], &t.state()["reason"]), (&"unreachable".into(), &Value::Null));
	echo(tcp(DIRECT, at(V4, ECHO)).unwrap(), b"this one does not need it");
	// a server in the local network, to which access may be denied by the system
	t.engine.set_server(Server::new(LAN, CLOSED, KEY, Via::default()));
	assert_eq!(tcp(PROXIED, at(V4, ECHO)).unwrap_err().kind(), ErrorKind::ConnectionRefused);
	assert_eq!((&t.state()["server"], &t.state()["reason"]), (&"local".into(), &Value::Null));
	let s = Server::new("no-such-name.invalid", SERVER, KEY, Via::default());
	t.engine.set_server(s);
	assert!(tcp(PROXIED, at(V4, ECHO)).is_err());
	assert_eq!((&t.state()["server"], &t.state()["reason"]), (&"unresolved".into(), &"unresolved".into()));
	t.engine.set_server(None);
	assert_eq!(tcp(PROXIED, at(V4, ECHO)).unwrap_err().kind(), ErrorKind::ConnectionRefused);
	t.server(SERVER, KEY);
	echo(tcp(PROXIED, at(V4, ECHO)).unwrap(), b"back");
	t.wait_for("it answers", |s| s["server"] == "ok" && s["reason"].is_null());
}

fn a_server_that_does_not_respond(t: &Test) {
	for (port, key) in [(MUTE, KEY), (SERVER, OTHER_KEY)] {
		t.server(port, key);
		let mut s = tcp(PROXIED, at(V4, ECHO)).unwrap();
		_ = s.write_all(b"x");
		s.shutdown(Shutdown::Write).unwrap();
		if port == MUTE {
			// after 10 seconds without a response
			t.wait_for("silent", |s| s["server"] == "silent");
		} else {
			_ = s.read(&mut [0; 9]);
			t.wait_for("another key", |s| s["server"] == "silent");
		}
	}
	t.server(SERVER, KEY);
}

fn an_app_whose_destinations_do_not_respond(t: &Test) {
	echo(tcp(PROXIED, at(V4, ECHO)).unwrap(), b"the server works");
	for ip in [V4, "203.0.113.3", V4] {
		let mut s = tcp(PROXIED_TOO, at(ip, SILENT)).unwrap();
		s.write_all(b"x").unwrap();
		s.shutdown(Shutdown::Write).unwrap();
		assert_eq!(s.read(&mut [0; 9]).unwrap(), 0);
	}
	t.wait_for("trouble", |s| s["troubles"][0]["uid"] == 10023 && s["troubles"][0]["count"] == 3);
	echo(tcp(PROXIED_TOO, at(V4, ECHO)).unwrap(), b"now it does");
	t.wait_for("no trouble", |s| s["troubles"].as_array().unwrap().is_empty());
	// A response to any older connection is sufficient.
	let mut long = tcp(PROXIED_TOO, at(V4, ECHO)).unwrap();
	for ip in [V4, "203.0.113.3", V4, "203.0.113.3"] {
		sleep(Duration::from_millis(1200));
		long.write_all(b"x").unwrap();
		long.read_exact(&mut [0; 1]).unwrap();
		let mut s = tcp(PROXIED_TOO, at(ip, SILENT)).unwrap();
		s.write_all(b"x").unwrap();
		s.shutdown(Shutdown::Write).unwrap();
		assert_eq!(s.read(&mut [0; 9]).unwrap(), 0);
	}
	assert!(t.state()["troubles"].as_array().unwrap().is_empty(), "{}", t.state());
	quic_without_a_response(t);
}

/// The first packet of a QUIC client, as far as it is not encrypted.
fn initial(version: u32, size: usize) -> Vec<u8> {
	let mut p = vec![0; size];
	p[0] = 0xc3;
	p[1..5].copy_from_slice(&version.to_be_bytes());
	p
}

fn quic_without_a_response(t: &Test) {
	let none = |t: &Test| t.state()["troubles"].as_array().unwrap().is_empty();
	let places = [V4, "203.0.113.3", V4];
	let ask = |p: &[u8]| -> Vec<UdpSocket> {
		places.iter().map(|ip| { let s = udp(PROXIED_TOO, at(ip, SILENT)); s.send(p).unwrap(); s }).collect()
	};
	let again = |all: &[UdpSocket], p: &[u8]| {
		sleep(Duration::from_millis(2500));
		for s in all {
			s.send(p).unwrap();
		}
	};
	let quic = initial(1, 1200);
	// No response is expected for these: too short, no version, or a different protocol. The same
	// applies to connections that the app has closed immediately.
	let short = initial(1, 1199);
	let versions = initial(0, 1200);
	let others = [ask(&short), ask(&versions), ask(&[0x80; 1200])];
	let once = ask(&quic);
	again(&others[0], &short);
	for s in others[1].iter().chain(&others[2]) {
		s.send(&versions).unwrap();
	}
	sleep(Duration::from_secs(8));
	assert!(none(t), "{}", t.state());
	// Connections with further packets count.
	drop(once);
	let all = ask(&quic);
	again(&all, &quic);
	sleep(Duration::from_secs(6));
	assert!(none(t), "not reported within 10 seconds");
	t.wait_for("trouble with QUIC", |s| s["troubles"][0]["uid"] == 10023 && s["troubles"][0]["count"] == 3);
	// A response without a QUIC connection does not reset the count.
	let ping = udp(PROXIED_TOO, at(V4, ECHO));
	ping.send(b"x").unwrap();
	ping.recv(&mut [0; 9]).unwrap();
	assert!(!none(t));
	let works = udp(PROXIED_TOO, at(V4, ECHO));
	works.send(&quic).unwrap();
	works.recv(&mut [0; 1500]).unwrap();
	t.wait_for("QUIC works", |s| s["troubles"].as_array().unwrap().is_empty());
	// Browsers try QUIC and TCP at the same time, and a response over TCP is sufficient.
	let all = ask(&quic);
	sleep(Duration::from_millis(100));
	echo(tcp(PROXIED_TOO, at(V4, ECHO)).unwrap(), b"over TCP");
	again(&all, &quic);
	sleep(Duration::from_secs(9));
	assert!(none(t), "{}", t.state());
}

fn the_server_test_reports_the_error(t: &Test) {
	let trial = |host: &str, port, key| {
		let s = Server::new(host, port, key, Via::default()).unwrap();
		let trial = t.runtime.spawn(async move { s.trial(&Network::default()).await.map(|_| ()).map_err(|h| h.reason().unwrap_or(h.word().into())) });
		t.runtime.block_on(trial).unwrap()
	};
	assert_eq!(trial("127.0.0.1", SERVER, KEY), Ok(()));
	assert_eq!(trial("127.0.0.1", SERVER, OTHER_KEY), Err("silent".into()));
	assert_eq!(trial("127.0.0.1", CLOSED, KEY), Err("unreachable".into()));
	assert_eq!(trial("no-such-name.invalid", SERVER, KEY), Err("unresolved".into()));
}

fn the_resolver_for_the_server_can_be_changed(t: &Test) {
	let trial = |resolver: &str, name| {
		let s = Server::new(name, SERVER, KEY, Via { resolvers: vec![resolver.parse().unwrap()], bootstrap: None }).unwrap();
		let trial = t.runtime.spawn(async move { s.trial(&Network::default()).await.map(|_| ()).map_err(|h| h.reason().unwrap_or(h.word().into())) });
		t.runtime.block_on(trial).unwrap()
	};
	assert_eq!(trial("203.0.113.10", "vpn.example.com"), Ok(()));
	assert_eq!(trial("203.0.113.10", "big.vpn.example.com"), Ok(()), "by TCP");
	let began = Instant::now();
	assert_eq!(trial("203.0.113.11", "vpn.example.com"), Err("unreachable".into()), "and no other resolver is used");
	assert!(began.elapsed() < Duration::from_secs(6));
}

fn stop_releases_all_resources(t: &Test) {
	t.engine.stop();
	sleep(Duration::from_millis(200));
	// the interface is removed when all descriptors are closed
	wait(|| tcp(PROXIED, at(V4, ECHO)).is_err_and(|e| e.kind() == ErrorKind::NetworkUnreachable));
	let _guard = t.runtime.enter();
	t.engine.start(new_interface()).unwrap();
	echo(tcp(PROXIED, at(V4, ECHO)).unwrap(), b"another interface");
}

fn throughput(_: &Test) {
	for (name, app) in [("proxy", PROXIED), ("direct", DIRECT)] {
		let began = Instant::now();
		let mut s = tcp(app, at(V4, SOURCE)).unwrap();
		s.write_all(&[200]).unwrap();
		let mut b = vec![0; 1 << 20];
		let mut all = 0;
		while let Ok(n @ 1..) = s.read(&mut b) {
			all += n;
		}
		assert_eq!(all, 200 << 20);
		let down = all as f64 / began.elapsed().as_secs_f64() / 1e6;
		let began = Instant::now();
		let mut s = tcp(app, at(V4, SINK)).unwrap();
		for _ in 0..200 {
			s.write_all(&b).unwrap();
		}
		s.shutdown(Shutdown::Write).unwrap();
		s.read_exact(&mut [0; 4]).unwrap();
		println!("    {name}: {down:.0} MB/s down, {:.0} MB/s up", all as f64 / began.elapsed().as_secs_f64() / 1e6);
	}
}

macro_rules! tests {
	($($name:ident),* $(,)?) => { [$((stringify!($name), $name as fn(&Test))),*] };
}

fn main() {
	unsafe {
		check(libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS));
		check(libc::mount(c"none".as_ptr(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()));
		// the server resolves the host name used by the test
		let hosts = std::env::temp_dir().join(format!("hosts.{}", std::process::id()));
		std::fs::write(&hosts, format!("{V4} connectivitycheck.gstatic.com\n")).unwrap();
		let hosts = std::ffi::CString::new(hosts.into_os_string().into_encoded_bytes()).unwrap();
		check(libc::mount(hosts.as_ptr(), c"/etc/hosts".as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null()));
		check(libc::unlink(hosts.as_ptr()));
		let mut l: libc::rlimit = zeroed();
		check(libc::getrlimit(libc::RLIMIT_NOFILE, &mut l));
		l.rlim_cur = l.rlim_max;
		check(libc::setrlimit(libc::RLIMIT_NOFILE, &l));
	}
	configure("lo", &[("127.0.0.1", 8), ("203.0.113.1", 24), ("1.1.1.1", 32), (LAN, 32)], &[V6], false);
	_ = engine::dns::NETWORK.set("203.0.113.9:53".parse().unwrap());
	let places = places();
	let mute = TcpListener::bind(("127.0.0.1", MUTE)).unwrap();
	spawn(move || {
		let mut all = Vec::new();
		for s in mute.incoming() {
			all.push(s);
		}
	});
	let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
	let there = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
	there.spawn(shadowsocks());
	let engine = Engine::new(Arc::new(Ports));
	engine.set_policy(Policy::parse(POLICY).unwrap());
	let test = Test { engine, runtime, places };
	test.server(SERVER, KEY);
	wait(|| TcpStream::connect(("127.0.0.1", SERVER)).is_ok());

	let only = std::env::args().nth(1).filter(|a| !a.starts_with('-'));
	let apps = std::thread::Builder::new()
		.name("apps".into())
		.spawn(move || {
			check(unsafe { libc::unshare(libc::CLONE_NEWNET) });
			{
				let _guard = test.runtime.enter();
				test.engine.start(new_interface()).unwrap();
			}
			let mut failed = 0;
			for (name, run) in tests![
				tcp_in_both_directions,
				the_destination_sends_first,
				connections_can_be_half_closed,
				only_lost_connections_time_out,
				a_slow_reader_receives_all_data,
				concurrent_connections,
				rejected_connections_fail_immediately,
				a_rejected_quic_connection_receives_the_error_while_idle,
				unknown_owners_are_rejected,
				the_owner_lookup_is_repeated,
				closed_sockets_are_not_recorded,
				a_closed_port_ends_the_connection,
				connections_end_with_the_app,
				udp_in_both_directions,
				udp_is_full_cone,
				a_udp_session_survives_a_network_change,
				dns_uses_the_route_of_the_app,
				long_dns_responses_use_tcp,
				dns_works_without_udp_support_of_the_server,
				the_remote_resolver_can_be_changed,
				dns_recovers_from_too_many_queries,
				dns_over_tls_is_only_rejected_at_the_resolver,
				other_protocols_are_rejected_and_recorded,
				the_local_network_uses_the_route_of_the_app,
				the_number_of_connections_is_limited,
				only_connections_with_a_changed_route_are_closed,
				an_unreachable_server,
				a_server_that_does_not_respond,
				an_app_whose_destinations_do_not_respond,
				the_server_test_reports_the_error,
				the_resolver_for_the_server_can_be_changed,
				stop_releases_all_resources,
				throughput,
			] {
				if only.as_ref().is_some_and(|o| !name.contains(o.as_str())) {
					continue;
				}
				test.engine.journal.clear();
				let began = Instant::now();
				let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&test))).is_ok();
				println!("{} {name} ({:.1} s)", if ok { "ok  " } else { "FAIL" }, began.elapsed().as_secs_f32());
				failed += !ok as usize;
			}
			// everything runs in this process
			std::process::exit(failed.min(1) as i32);
		})
		.unwrap();
	_ = apps.join();
	std::process::exit(1);
}
