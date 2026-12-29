// SPDX-License-Identifier: GPL-2.0-or-later
//! Every transport against resolvers that behave, and against those that do not. The numbers are
//! those of test-plan.md.

use bytes::Bytes;
use http::{HeaderMap, Method, Response, Version};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType, date_time_ymd};
use resolver::message::{self, A, AAAA};
use resolver::{Cause, Fault, Found, Via, look_up};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::time::sleep;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const NAME: &str = "vps.example";
const RESOLVER: &str = "dns.example";
const FOUR: [u8; 4] = [192, 0, 2, 1];
const SIX: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
/// What a user may be left waiting for, with some time for a busy machine.
const LIMIT: Duration = Duration::from_millis(7500);

// ---- DNS ----

fn kind_of(q: &[u8]) -> u16 {
	let end = message::question(q).unwrap().len() + 14;
	u16::from_be_bytes([q[end], q[end + 1]])
}

fn respond(q: &[u8], rcode: u8, address: Option<IpAddr>) -> Vec<u8> {
	let end = message::question(q).unwrap().len() + 18;
	let mut m = q[..end].to_vec();
	(m[2], m[3]) = (0x81, 0x80 | rcode);
	m[6..12].fill(0);
	if let Some(ip) = address {
		let (kind, data) = match ip {
			IpAddr::V4(ip) => (A, ip.octets().to_vec()),
			IpAddr::V6(ip) => (AAAA, ip.octets().to_vec()),
		};
		m[7] = 1;
		m.extend([0xc0, 12]);
		m.extend(kind.to_be_bytes());
		m.extend([0, 1, 0, 0, 0, 90, 0, data.len() as u8]);
		m.extend(data);
	}
	m
}

/// NAME has both addresses. The others are for what a resolver may say of a name.
fn answer(q: &[u8]) -> Vec<u8> {
	let kind = kind_of(q);
	let address = match kind {
		A => IpAddr::from(FOUR),
		_ => IpAddr::from(SIX),
	};
	match message::question(q).unwrap().as_str() {
		NAME => respond(q, 0, Some(address)),
		RESOLVER => respond(q, 0, (kind == A).then_some([127, 0, 0, 1].into())),
		"blocked.example" => respond(q, 0, Some(if kind == A { IpAddr::from([0; 4]) } else { IpAddr::from([0; 16]) })),
		"empty.example" => respond(q, 0, None),
		"broken.example" => respond(q, 2, None),
		"refused.example" => respond(q, 5, None),
		_ => respond(q, 3, None),
	}
}

// ---- certificates ----

struct Pki {
	roots: PathBuf,
	ca: CertifiedIssuer<'static, KeyPair>,
}

static PKI: LazyLock<Pki> = LazyLock::new(|| {
	let ca = issuer("the CA of the test");
	let roots = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("roots-{}", std::process::id()));
	std::fs::create_dir_all(&roots).unwrap();
	// as those of Android are, with text after it
	std::fs::write(roots.join("0a1b2c3d.0"), format!("{}Certificate:\n    Data:\n", ca.pem())).unwrap();
	Pki { roots, ca }
});

fn issuer(name: &str) -> CertifiedIssuer<'static, KeyPair> {
	let mut p = CertificateParams::new([]).unwrap();
	p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
	p.distinguished_name.push(rcgen::DnType::CommonName, name);
	CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap()
}

/// What is wrong with the certificate.
#[derive(Clone, Copy, PartialEq)]
enum Flaw {
	None,
	Expired,
	Early,
	OtherName,
	OtherIssuer,
	SelfSigned,
}

fn certificate(flaw: Flaw) -> (Vec<CertificateDer<'static>>, PrivatePkcs8KeyDer<'static>) {
	let mut p = CertificateParams::new([if flaw == Flaw::OtherName { "other.example" } else { RESOLVER }.to_string()]).unwrap();
	if flaw != Flaw::OtherName {
		p.subject_alt_names.push(SanType::IpAddress([127, 0, 0, 1].into()));
	}
	match flaw {
		Flaw::Expired => (p.not_before, p.not_after) = (date_time_ymd(2020, 1, 1), date_time_ymd(2021, 1, 1)),
		Flaw::Early => (p.not_before, p.not_after) = (date_time_ymd(2090, 1, 1), date_time_ymd(2091, 1, 1)),
		_ => {}
	}
	let key = KeyPair::generate().unwrap();
	let der = PrivatePkcs8KeyDer::from(key.serialize_der());
	let leaf = match flaw {
		Flaw::OtherIssuer => p.signed_by(&key, &issuer("somebody")).unwrap(),
		Flaw::SelfSigned => p.self_signed(&key).unwrap(),
		_ => p.signed_by(&key, &PKI.ca).unwrap(),
	};
	(vec![leaf.der().clone()], der)
}

// ---- resolvers ----

/// What a server has seen.
#[derive(Default)]
struct Seen {
	connections: AtomicUsize,
	queries: Mutex<Vec<Vec<u8>>>,
	/// The name in the handshake, for each connection.
	names: Mutex<Vec<Option<String>>>,
	requests: Mutex<Vec<(Method, String, HeaderMap)>>,
}

impl Seen {
	/// The names that were asked for, each once.
	fn asked(&self) -> Vec<String> {
		let mut all: Vec<_> = self.queries.lock().unwrap().iter().map(|q| message::question(q).unwrap()).collect();
		all.sort();
		all.dedup();
		all
	}
}

/// How a server with a stream behaves once it has the queries.
#[derive(Clone, Copy, PartialEq)]
enum Way {
	/// Both answers, the last first, in pieces.
	Right,
	Mute,
	Hangs,
	/// Answers another question.
	Other,
	/// Records that go beyond the end.
	Cut,
	/// Only that for A.
	Half,
}

async fn tcp_at(at: SocketAddr) -> (TcpListener, u16) {
	let l = TcpListener::bind(at).await.unwrap();
	let port = l.local_addr().unwrap().port();
	(l, port)
}

fn local(port: u16) -> SocketAddr {
	([127, 0, 0, 1], port).into()
}

async fn frame(s: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
	let mut m = vec![0; s.read_u16().await.ok()? as usize];
	s.read_exact(&mut m).await.ok()?;
	Some(m)
}

async fn serve_stream(mut s: impl AsyncRead + AsyncWrite + Unpin, way: Way, seen: Arc<Seen>) {
	let (Some(one), Some(two)) = (frame(&mut s).await, frame(&mut s).await) else { return };
	seen.queries.lock().unwrap().extend([one.clone(), two.clone()]);
	let mut out = Vec::new();
	for q in [two, one] {
		let mut m = answer(&q);
		match way {
			Way::Right => {}
			Way::Mute => {
				_ = s.read_u8().await;
				return;
			}
			Way::Hangs => return,
			Way::Other => m[14] ^= 1,
			Way::Cut => m.truncate(m.len() - 1),
			Way::Half if kind_of(&q) == AAAA => continue,
			Way::Half => {}
		}
		out.extend(message::framed(&m));
	}
	for part in out.chunks(33) {
		s.write_all(part).await.unwrap();
		s.flush().await.unwrap();
		sleep(Duration::from_millis(2)).await;
	}
	_ = s.read_u8().await;
}

async fn tcp(way: Way) -> (u16, Arc<Seen>) {
	let (l, port) = tcp_at(local(0)).await;
	let seen = Arc::new(Seen::default());
	let all = seen.clone();
	tokio::spawn(async move {
		while let Ok((s, _)) = l.accept().await {
			all.connections.fetch_add(1, SeqCst);
			tokio::spawn(serve_stream(s, way, all.clone()));
		}
	});
	(port, seen)
}

fn tls_config(flaw: Flaw, protocols: &[&str], versions: &[&'static rustls::SupportedProtocolVersion]) -> TlsAcceptor {
	let (chain, key) = certificate(flaw);
	let mut c = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
		.with_protocol_versions(versions)
		.unwrap()
		.with_no_client_auth()
		.with_single_cert(chain, key.into())
		.unwrap();
	c.alpn_protocols = protocols.iter().map(|p| p.as_bytes().to_vec()).collect();
	TlsAcceptor::from(Arc::new(c))
}

/// Serves each connection that gets through the handshake.
async fn over_tls<F: Future<Output = ()> + Send + 'static>(accept: TlsAcceptor, serve: impl Fn(TlsStream<TcpStream>, Arc<Seen>) -> F + Send + Sync + 'static) -> (u16, Arc<Seen>) {
	let (l, port) = tcp_at(local(0)).await;
	let seen = Arc::new(Seen::default());
	let (all, serve) = (seen.clone(), Arc::new(serve));
	tokio::spawn(async move {
		while let Ok((s, _)) = l.accept().await {
			all.connections.fetch_add(1, SeqCst);
			let (accept, all, serve) = (accept.clone(), all.clone(), serve.clone());
			tokio::spawn(async move {
				if let Ok(s) = accept.accept(s).await {
					all.names.lock().unwrap().push(s.get_ref().1.server_name().map(str::to_string));
					serve(s, all).await;
				}
			});
		}
	});
	(port, seen)
}

async fn dot(flaw: Flaw, way: Way) -> (u16, Arc<Seen>) {
	over_tls(tls_config(flaw, &[], rustls::ALL_VERSIONS), move |s, seen| serve_stream(s, way, seen)).await
}

/// What a server for DNS over HTTPS answers each request with.
type Reply = fn(&[u8]) -> (u16, &'static str, Vec<u8>);

const DNS: &str = "application/dns-message";

async fn serve_http(s: TlsStream<TcpStream>, reply: Reply, seen: Arc<Seen>) {
	let Ok(mut c) = h2::server::handshake(s).await else { return };
	while let Some(Ok((request, mut respond))) = c.accept().await {
		let seen = seen.clone();
		tokio::spawn(async move {
			let (head, mut body) = request.into_parts();
			assert_eq!(head.version, Version::HTTP_2);
			let mut q = Vec::new();
			while let Some(Ok(part)) = body.data().await {
				q.extend(part);
			}
			seen.queries.lock().unwrap().push(q.clone());
			seen.requests.lock().unwrap().push((head.method, head.uri.to_string(), head.headers));
			let (status, kind, m) = reply(&q);
			match status {
				0 => return sleep(LIMIT * 2).await,
				1 => return respond.send_reset(h2::Reason::INTERNAL_ERROR),
				_ => {}
			}
			let head = Response::builder().status(status).header("content-type", kind).body(()).unwrap();
			let Ok(mut out) = respond.send_response(head, m.is_empty()) else { return };
			// in two parts, of which the second is as long as there is room for
			let half = m.len().min(20);
			if !m.is_empty() {
				_ = out.send_data(Bytes::copy_from_slice(&m[..half]), false);
				_ = out.send_data(Bytes::copy_from_slice(&m[half..]), true);
			}
		});
	}
}

async fn doh(flaw: Flaw, reply: Reply) -> (u16, Arc<Seen>) {
	over_tls(tls_config(flaw, &["h2"], rustls::ALL_VERSIONS), move |s, seen| serve_http(s, reply, seen)).await
}

fn right(q: &[u8]) -> (u16, &'static str, Vec<u8>) {
	(200, DNS, answer(q))
}

/// Over UDP, with what `reply` says to the nth query, and over TCP at the same port.
async fn udp(way: Way, reply: impl Fn(usize, &[u8]) -> Vec<Vec<u8>> + Send + 'static) -> (u16, Arc<Seen>, Arc<Seen>) {
	let (port, by_tcp) = tcp(way).await;
	let s = UdpSocket::bind(local(port)).await.unwrap();
	let seen = Arc::new(Seen::default());
	let all = seen.clone();
	tokio::spawn(async move {
		let mut b = [0; 4096];
		while let Ok((n, from)) = s.recv_from(&mut b).await {
			let q = &b[..n];
			all.queries.lock().unwrap().push(q.to_vec());
			for m in reply(all.connections.fetch_add(1, SeqCst), q) {
				s.send_to(&m, from).await.unwrap();
			}
		}
	});
	(port, seen, by_tcp)
}

/// Where nothing listens, by UDP or TCP. It is not given to another test, as this one keeps it.
async fn closed() -> (u16, TcpSocket) {
	let s = TcpSocket::new_v4().unwrap();
	s.bind(local(0)).unwrap();
	(s.local_addr().unwrap().port(), s)
}

/// Where no connection is made or refused: the queue for them is full.
async fn black_hole(at: SocketAddr) -> (u16, Vec<TcpStream>, TcpListener) {
	let s = TcpSocket::new_v4().unwrap();
	s.bind(at).unwrap();
	let l = s.listen(0).unwrap();
	let at = l.local_addr().unwrap();
	let mut held = Vec::new();
	while let Ok(Ok(s)) = tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(at)).await {
		held.push(s);
	}
	(at.port(), held, l)
}

// ---- the lookup ----

async fn ask_for(name: &str, resolvers: &[&str], bootstrap: Option<u16>) -> (Result<Found, Fault>, Duration) {
	let via = Via { resolvers: resolvers.iter().map(|r| r.parse().unwrap()).collect(), bootstrap: bootstrap.map(local) };
	let began = Instant::now();
	let found = look_up(name, &via, &PKI.roots).await;
	assert!(began.elapsed() < LIMIT * resolvers.len() as u32, "{:?}", began.elapsed());
	(found, began.elapsed())
}

async fn ask(resolver: &str) -> Result<Found, Fault> {
	ask_for(NAME, &[resolver], None).await.0
}

async fn reason(resolver: &str) -> String {
	ask(resolver).await.unwrap_err().reason.to_string()
}

fn both() -> Result<Found, Fault> {
	Ok(Found { addresses: vec![SIX.into(), FOUR.into()], ttl: 90 })
}

// ---- P: plain ----

#[tokio::test]
async fn p1_udp_alone_is_enough() {
	let (port, seen, tcp) = udp(Way::Right, |_, q| vec![answer(q)]).await;
	assert_eq!(ask(&format!("127.0.0.1:{port}")).await, both());
	assert_eq!((seen.queries.lock().unwrap().len(), tcp.connections.load(SeqCst)), (2, 0));
}

#[tokio::test]
async fn p2_what_is_not_the_answer_is_not_taken_for_it() {
	let (port, _, tcp) = udp(Way::Right, |_, q| {
		let good = answer(q);
		let mut number = good.clone();
		number[1] ^= 1;
		let mut name = good.clone();
		name[13] ^= 1;
		let far = respond(q, 0, Some([198, 51, 100, 9].into()));
		let mut forged = far.clone();
		forged[0] ^= 0x80;
		vec![vec![], good[..7].to_vec(), number, name, q.to_vec(), good[..good.len() - 1].to_vec(), forged, good]
	})
	.await;
	assert_eq!(ask(&format!("127.0.0.1:{port}")).await, both());
	assert_eq!(tcp.connections.load(SeqCst), 0);
}

#[tokio::test]
async fn p3_a_query_that_is_lost_is_sent_again() {
	let (port, seen, tcp) = udp(Way::Right, |n, q| if n < 2 { vec![] } else { vec![answer(q)] }).await;
	assert_eq!(ask(&format!("127.0.0.1:{port}")).await, both());
	assert_eq!((seen.queries.lock().unwrap().len(), tcp.connections.load(SeqCst)), (4, 0));
}

#[tokio::test]
async fn p4_an_answer_that_is_too_long_comes_by_tcp() {
	let (port, seen, tcp) = udp(Way::Right, |_, q| {
		let mut m = respond(q, 0, None);
		m[2] |= 2;
		vec![m]
	})
	.await;
	let (found, took) = ask_for(NAME, &[&format!("127.0.0.1:{port}")], None).await;
	assert_eq!(found, both());
	assert!(took < Duration::from_millis(500), "{took:?}");
	assert_eq!((seen.queries.lock().unwrap().len(), tcp.connections.load(SeqCst)), (2, 1));
}

#[tokio::test]
async fn p5_without_udp_there_is_tcp() {
	// dropped, and refused by the host, which is known at once
	let (port, _, tcp) = udp(Way::Right, |_, _| vec![]).await;
	assert_eq!(ask(&format!("127.0.0.1:{port}")).await, both());
	assert_eq!(tcp.connections.load(SeqCst), 1);
	let (port, _) = self::tcp(Way::Right).await;
	let (found, took) = ask_for(NAME, &[&format!("127.0.0.1:{port}")], None).await;
	assert_eq!(found, both());
	assert!(took < Duration::from_millis(500), "{took:?}");
}

#[tokio::test]
async fn p6_one_of_two_answers_is_enough() {
	let (port, _, tcp) = udp(Way::Right, |_, q| if kind_of(q) == AAAA { vec![] } else { vec![answer(q)] }).await;
	assert_eq!(ask(&format!("127.0.0.1:{port}")).await, Ok(Found { addresses: vec![FOUR.into()], ttl: 90 }));
	assert_eq!(tcp.connections.load(SeqCst), 0);
}

#[tokio::test]
async fn p7_nobody_is_there() {
	let (port, _held) = closed().await;
	let (found, took) = ask_for(NAME, &[&format!("127.0.0.1:{port}")], None).await;
	assert_eq!(found.unwrap_err().reason.cause, Cause::Unreachable);
	assert!(took < Duration::from_millis(500), "{took:?}");
	let (port, _, _) = udp(Way::Mute, |_, _| vec![]).await;
	let (found, took) = ask_for(NAME, &[&format!("127.0.0.1:{port}")], None).await;
	assert_eq!(found.unwrap_err().reason.cause, Cause::Silent);
	assert!(took < Duration::from_secs(4), "{took:?}");
}

#[tokio::test]
async fn p8_tcp_alone() {
	let (port, seen, tcp) = udp(Way::Right, |_, q| vec![answer(q)]).await;
	assert_eq!(ask(&format!("tcp://127.0.0.1:{port}")).await, both());
	assert_eq!((seen.queries.lock().unwrap().len(), tcp.connections.load(SeqCst)), (0, 1));
}

// ---- A: what the answer says ----

#[tokio::test]
async fn a1_what_a_resolver_says_of_a_name() {
	let (udp, ..) = udp(Way::Right, |_, q| vec![answer(q)]).await;
	let (dot, _) = dot(Flaw::None, Way::Right).await;
	let (doh, _) = doh(Flaw::None, right).await;
	for r in [format!("127.0.0.1:{udp}"), format!("tls://127.0.0.1:{dot}"), format!("https://127.0.0.1:{doh}/dns-query")] {
		for (name, cause) in [
			("none.example", Cause::NoName),
			("empty.example", Cause::NoAddress),
			("blocked.example", Cause::NoAddress),
			("broken.example", Cause::Refused),
			("refused.example", Cause::Refused),
			("not..a.name", Cause::NoName),
		] {
			let (found, took) = ask_for(name, &[&r], None).await;
			assert_eq!(found.unwrap_err().reason.cause, cause, "{name} by {r}");
			assert!(took < Duration::from_millis(500), "{name} by {r}: {took:?}");
		}
	}
}

#[tokio::test]
async fn a2_broken_answers_over_a_stream() {
	for (way, cause) in [(Way::Other, "malformed"), (Way::Cut, "malformed"), (Way::Hangs, "silent")] {
		let (plain, _) = tcp(way).await;
		let (dot, _) = dot(Flaw::None, way).await;
		assert_eq!(reason(&format!("tcp://127.0.0.1:{plain}")).await, cause);
		assert_eq!(reason(&format!("tls://127.0.0.1:{dot}")).await, cause);
	}
}

// ---- T: DNS over TLS ----

#[tokio::test]
async fn t1_both_queries_share_a_connection() {
	let (port, seen) = dot(Flaw::None, Way::Right).await;
	assert_eq!(ask(&format!("tls://127.0.0.1:{port}")).await, both());
	assert_eq!(seen.connections.load(SeqCst), 1);
	// RFC 6066 3: an address is no name to send
	assert_eq!(*seen.names.lock().unwrap(), [None]);
	for q in &*seen.queries.lock().unwrap() {
		assert_eq!(q.len(), 128, "how long the name is can be seen");
	}
}

#[tokio::test]
async fn t2_tls_1_2_is_enough() {
	for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
		let (port, _) = over_tls(tls_config(Flaw::None, &[], &[version]), |s, seen| serve_stream(s, Way::Right, seen)).await;
		assert_eq!(ask(&format!("tls://127.0.0.1:{port}")).await, both(), "{version:?}");
	}
}

#[tokio::test]
async fn t3_the_certificate_has_to_be_right() {
	for (flaw, why) in [
		(Flaw::Expired, "certificate-expired"),
		(Flaw::Early, "certificate-early"),
		(Flaw::OtherName, "certificate-name"),
		(Flaw::OtherIssuer, "certificate"),
		(Flaw::SelfSigned, "certificate"),
	] {
		let (bootstrap, at_bootstrap, by_tcp) = udp(Way::Right, |_, q| vec![answer(q)]).await;
		let (dot, seen_dot) = dot(flaw, Way::Right).await;
		let (doh, seen_doh) = doh(flaw, right).await;
		for host in ["127.0.0.1", RESOLVER] {
			for r in [format!("tls://{host}:{dot}"), format!("https://{host}:{doh}/dns-query")] {
				let (found, took) = ask_for(NAME, &[&r], Some(bootstrap)).await;
				assert_eq!(found.unwrap_err().reason.to_string(), why, "{r}");
				assert!(took < Duration::from_millis(500), "{r}: {took:?}");
			}
		}
		// nobody has learned the name of the server, by whichever way
		assert_eq!((seen_dot.asked(), seen_doh.asked()), (vec![], vec![]));
		assert_eq!((at_bootstrap.asked(), by_tcp.connections.load(SeqCst)), (vec![RESOLVER.to_string()], 0));
	}
}

#[tokio::test]
async fn t4_nothing_to_trust() {
	let (port, seen) = dot(Flaw::None, Way::Right).await;
	let via = Via { resolvers: vec![format!("tls://127.0.0.1:{port}").parse().unwrap()], bootstrap: None };
	let empty = PKI.roots.with_extension("empty");
	std::fs::create_dir_all(&empty).unwrap();
	for dir in [&empty, &PKI.roots.with_extension("none")] {
		assert_eq!(look_up(NAME, &via, dir).await.unwrap_err().reason.cause, Cause::Certificate);
	}
	assert_eq!(seen.connections.load(SeqCst), 0);
}

#[tokio::test]
async fn t5_no_tls_there() {
	// it answers in plain text, closes, or says nothing
	let (l, port) = tcp_at(local(0)).await;
	tokio::spawn(async move {
		while let Ok((mut s, _)) = l.accept().await {
			_ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
			_ = s.read(&mut [0; 2048]).await;
		}
	});
	assert_eq!(reason(&format!("tls://127.0.0.1:{port}")).await, "tls");
	assert_eq!(reason(&format!("https://127.0.0.1:{port}/dns-query")).await, "tls");
	let (l, port) = tcp_at(local(0)).await;
	tokio::spawn(async move { while l.accept().await.is_ok() {} });
	assert_eq!(reason(&format!("tls://127.0.0.1:{port}")).await, "tls");
}

#[tokio::test]
async fn t6_each_step_ends_and_says_which_it_was() {
	let (hole, _held, _l) = black_hole(local(0)).await;
	let (l, still) = tcp_at(local(0)).await;
	tokio::spawn(async move {
		let mut held = Vec::new();
		while let Ok((s, _)) = l.accept().await {
			held.push(s);
		}
	});
	let (mute, _) = dot(Flaw::None, Way::Mute).await;
	let (slow, _) = doh(Flaw::None, |_| (0, "", vec![])).await;
	let (hole, still, mute, slow) = (format!("tls://127.0.0.1:{hole}"), format!("tls://127.0.0.1:{still}"), format!("tls://127.0.0.1:{mute}"), format!("https://127.0.0.1:{slow}/dns-query"));
	let all = tokio::join!(reason(&hole), reason(&still), reason(&mute), reason(&slow));
	assert_eq!(all, ("unreachable".into(), "tls".into(), "silent".into(), "silent".into()));
	let (port, _held) = closed().await;
	assert_eq!(reason(&format!("tls://127.0.0.1:{port}")).await, "unreachable");
}

#[tokio::test]
async fn t7_half_of_the_answers_is_enough() {
	let (port, _) = dot(Flaw::None, Way::Half).await;
	assert_eq!(ask(&format!("tls://127.0.0.1:{port}")).await, Ok(Found { addresses: vec![FOUR.into()], ttl: 90 }));
}

// ---- H: DNS over HTTPS ----

#[tokio::test]
async fn h1_the_requests_are_as_rfc_8484_has_them() {
	let (port, seen) = doh(Flaw::None, right).await;
	assert_eq!(ask(&format!("https://127.0.0.1:{port}/some/where?key=a%20b")).await, both());
	assert_eq!(seen.connections.load(SeqCst), 1);
	let requests = seen.requests.lock().unwrap();
	assert_eq!(requests.len(), 2);
	for (method, uri, headers) in &*requests {
		assert_eq!((method, uri), (&Method::POST, &format!("https://127.0.0.1:{port}/some/where?key=a%20b")));
		assert_eq!((&headers["accept"], &headers["content-type"], &headers["content-length"]), (&DNS.parse().unwrap(), &DNS.parse().unwrap(), &"128".parse().unwrap()));
		assert_eq!(headers.len(), 3, "{headers:?}");
	}
	for q in &*seen.queries.lock().unwrap() {
		assert_eq!((&q[..2], q.len()), (&[0, 0][..], 128));
	}
}

#[tokio::test]
async fn h2_what_is_not_an_answer() {
	let cases: [(Reply, &str); 9] = [
		(|q| (404, DNS, answer(q)), "http"),
		(|q| (500, DNS, answer(q)), "http"),
		(|_| (302, "text/html", vec![]), "http"),
		(|q| (200, "text/html", answer(q)), "http"),
		(|_| (1, "", vec![]), "http"),
		(|_| (200, DNS, vec![]), "malformed"),
		(|_| (200, DNS, vec![0; 70_000]), "malformed"),
		(|q| (200, DNS, answer(&q[..q.len() - 1])[..30].to_vec()), "malformed"),
		(|_| (200, DNS, respond(&message::query(0, "other.example", A).unwrap(), 0, Some(FOUR.into()))), "malformed"),
	];
	for (i, (reply, why)) in cases.into_iter().enumerate() {
		let (port, _) = doh(Flaw::None, reply).await;
		assert_eq!(reason(&format!("https://127.0.0.1:{port}/dns-query")).await, why, "case {i}");
	}
}

#[tokio::test]
async fn h3_only_http_2() {
	// it knows no ALPN, or has only the older one
	let plain = |s: TlsStream<TcpStream>, _| async move { drop(s) };
	let (port, _) = over_tls(tls_config(Flaw::None, &[], rustls::ALL_VERSIONS), plain).await;
	assert_eq!(reason(&format!("https://127.0.0.1:{port}/dns-query")).await, "http");
	let (port, _) = over_tls(tls_config(Flaw::None, &["http/1.1"], rustls::ALL_VERSIONS), plain).await;
	assert_eq!(reason(&format!("https://127.0.0.1:{port}/dns-query")).await, "http");
}

#[tokio::test]
async fn h4_one_request_may_fail() {
	let (port, _) = doh(Flaw::None, |q| if kind_of(q) == AAAA { (500, DNS, vec![]) } else { (200, "Application/DNS-Message; x=y", answer(q)) }).await;
	assert_eq!(ask(&format!("https://127.0.0.1:{port}/dns-query")).await, Ok(Found { addresses: vec![FOUR.into()], ttl: 90 }));
}

#[tokio::test]
async fn h5_the_connection_ends_too_early() {
	let (port, _) = over_tls(tls_config(Flaw::None, &["h2"], rustls::ALL_VERSIONS), |mut s, _| async move {
		_ = s.read(&mut [0; 4096]).await;
	})
	.await;
	assert_eq!(reason(&format!("https://127.0.0.1:{port}/dns-query")).await, "silent");
}

// ---- B: a resolver with a name ----

#[tokio::test]
async fn b1_its_name_is_resolved_first_and_that_is_all_the_bootstrap_learns() {
	let (bootstrap, at_bootstrap, _) = udp(Way::Right, |_, q| vec![answer(q)]).await;
	let (dot, at_dot) = dot(Flaw::None, Way::Right).await;
	let (doh, at_doh) = doh(Flaw::None, right).await;
	assert_eq!(ask_for(NAME, &[&format!("tls://{RESOLVER}:{dot}")], Some(bootstrap)).await.0, both());
	assert_eq!(ask_for(NAME, &[&format!("https://{RESOLVER}:{doh}/dns-query")], Some(bootstrap)).await.0, both());
	assert_eq!(at_bootstrap.asked(), [RESOLVER]);
	for seen in [at_dot, at_doh] {
		assert_eq!(seen.asked(), [NAME]);
		assert_eq!(*seen.names.lock().unwrap(), [Some(RESOLVER.to_string())]);
	}
}

#[tokio::test]
async fn b2_the_bootstrap_fails() {
	let (dot, seen) = dot(Flaw::None, Way::Right).await;
	let (none, _held) = closed().await;
	let (mute, ..) = udp(Way::Mute, |_, _| vec![]).await;
	let (good, ..) = udp(Way::Right, |_, q| vec![answer(q)]).await;
	for (host, bootstrap, why) in [
		(RESOLVER, none, "bootstrap.unreachable"),
		(RESOLVER, mute, "bootstrap.silent"),
		("none.example", good, "bootstrap.no-name"),
		("empty.example", good, "bootstrap.no-address"),
		("broken.example", good, "bootstrap.refused"),
	] {
		let found = ask_for(NAME, &[&format!("tls://{host}:{dot}")], Some(bootstrap)).await.0;
		assert_eq!(found.unwrap_err().reason.to_string(), why);
	}
	assert_eq!(seen.connections.load(SeqCst), 0);
}

#[tokio::test]
async fn b3_the_system_as_the_bootstrap() {
	let (dot, _) = dot(Flaw::OtherName, Way::Right).await;
	// it knows this name, so the next step is the one that fails
	assert_eq!(reason(&format!("tls://localhost:{dot}")).await, "certificate-name");
	assert_eq!(reason("tls://none.invalid").await, "bootstrap.unresolved");
}

#[tokio::test]
async fn b4_an_address_that_leads_nowhere_does_not_hold_up_the_others() {
	let (port, _) = dot(Flaw::None, Way::Right).await;
	let (_, _held, _l) = black_hole(([127, 0, 0, 2], port).into()).await;
	let (bootstrap, ..) = udp(Way::Right, |_, q| {
		let mut m = respond(q, 0, (kind_of(q) == A).then_some([127, 0, 0, 2].into()));
		if kind_of(q) == A {
			// the same record once more, with the address that works
			let mut record = m[m.len() - 16..].to_vec();
			record[15] = 1;
			m.extend(record);
			m[7] = 2;
		}
		vec![m]
	})
	.await;
	let (found, took) = ask_for(NAME, &[&format!("tls://{RESOLVER}:{port}")], Some(bootstrap)).await;
	assert_eq!(found, both());
	assert!((Duration::from_millis(250)..Duration::from_millis(1000)).contains(&took), "{took:?}");
}

// ---- L: who is asked ----

#[tokio::test]
async fn l1_the_next_one_only_if_the_first_cannot_answer() {
	let (one, at_one, _) = udp(Way::Right, |_, q| vec![answer(q)]).await;
	let (two, at_two, _) = udp(Way::Right, |_, q| vec![answer(q)]).await;
	let (none, _held) = closed().await;
	let [one, two, none] = [one, two, none].map(|p| format!("127.0.0.1:{p}"));
	assert_eq!(ask_for(NAME, &[&one, &two], None).await.0, both());
	// it knows that there is no such name
	assert_eq!(ask_for("none.example", &[&one, &two], None).await.0.unwrap_err().reason.cause, Cause::NoName);
	assert_eq!(at_two.queries.lock().unwrap().len(), 0);
	assert_eq!(ask_for(NAME, &[&none, &two], None).await.0, both());
	assert_eq!(ask_for("broken.example", &[&none, &two], None).await.0.unwrap_err().reason.cause, Cause::Refused);
	assert!(!at_one.asked().contains(&"broken.example".to_string()));
}

#[tokio::test]
async fn l2_the_system() {
	let found = look_up("localhost", &Via::default(), &PKI.roots).await.unwrap();
	assert!(found.addresses.iter().all(IpAddr::is_loopback) && found.ttl == 0);
	assert_eq!(look_up("none.invalid", &Via::default(), &PKI.roots).await.unwrap_err().reason.to_string(), "unresolved");
}

// ---- C: the program ----

fn resolve(args: &[&str]) -> (Option<i32>, String, String) {
	let out = Command::new(env!("CARGO_BIN_EXE_resolve")).args(args).output().unwrap();
	(out.status.code(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn c1_its_output() {
	let (port, ..) = udp(Way::Right, |_, q| vec![answer(q)]).await;
	let at = format!("127.0.0.1:{port}");
	// the address of the phone itself is the only one that surely has a route
	assert_eq!(resolve(&[RESOLVER, "", &at, ""]), (Some(0), format!("127.0.0.1 {RESOLVER}\n"), String::new()));
	let (code, out, err) = resolve(&[RESOLVER, "", &at, "", "none.example", "192.0.2.1", &at, ""]);
	assert_eq!((code, out), (Some(1), format!("127.0.0.1 {RESOLVER}\nno-name none.example\n")));
	assert_eq!(err, "bpfroute: names: failed to resolve server none.example: no-name: NXDOMAIN\n");
	let (_, out, _) = resolve(&[NAME, "192.0.2.1", &at, ""]);
	let mut lines: Vec<_> = out.lines().collect();
	lines.sort();
	assert_eq!(lines, [format!("192.0.2.1 {NAME}"), format!("2001:db8::1 {NAME}")]);
	let named = format!("tls://none.example:{port}");
	assert_eq!(resolve(&[NAME, "", &named, &at]).1, format!("bootstrap.no-name {NAME}\n"));
}

#[test]
fn c2_what_it_is_told() {
	assert_eq!(resolve(&["check", "tls://223.5.5.5"]), (Some(0), "address\n".into(), String::new()));
	assert_eq!(resolve(&["check", "https://dns.alidns.com/dns-query"]), (Some(0), "name\n".into(), String::new()));
	for wrong in ["", "dns.alidns.com", "127.0.0.1", "https://dns.google"] {
		assert_eq!(resolve(&["check", wrong]), (Some(1), String::new(), String::new()));
	}
	for wrong in [&["check"][..], &[NAME], &[NAME, "", "dns.example", ""], &[NAME, "", "tls://dns.example", "dns.example"], &[NAME, "", "tls://dns.example", "tls://223.5.5.5"]] {
		assert_eq!(resolve(wrong).0, Some(2), "{wrong:?}");
	}
	assert_eq!(resolve(&[]), (Some(0), String::new(), String::new()));
}

// ---- U: a resolver that others have written ----

#[tokio::test]
async fn u1_unbound() {
	if Command::new("unbound").arg("-V").stdout(Stdio::null()).status().is_err() {
		return eprintln!("SKIP: no unbound");
	}
	let dir = PKI.roots.with_extension("unbound");
	std::fs::create_dir_all(&dir).unwrap();
	let mut p = CertificateParams::new([RESOLVER.to_string()]).unwrap();
	p.subject_alt_names.push(SanType::IpAddress([127, 0, 0, 1].into()));
	let key = KeyPair::generate().unwrap();
	std::fs::write(dir.join("pem"), p.signed_by(&key, &PKI.ca).unwrap().pem()).unwrap();
	std::fs::write(dir.join("key"), key.serialize_pem()).unwrap();
	let (plain, a) = closed().await;
	let (dot, b) = closed().await;
	let (doh, c) = closed().await;
	drop((a, b, c));
	let d = dir.display();
	std::fs::write(
		dir.join("conf"),
		format!(
			"server:\n username: \"\"\n chroot: \"\"\n directory: \"{d}\"\n pidfile: \"\"\n use-syslog: no\n interface: 127.0.0.1@{plain}\n interface: 127.0.0.1@{dot}\n interface: 127.0.0.1@{doh}\n \
			 tls-port: {dot}\n https-port: {doh}\n tls-service-pem: \"{d}/pem\"\n tls-service-key: \"{d}/key\"\n local-zone: \"example.\" static\n \
			 local-data: \"{NAME}. 90 A 192.0.2.1\"\n local-data: \"{NAME}. 90 AAAA 2001:db8::1\"\n local-data: \"{RESOLVER}. A 127.0.0.1\"\n"
		),
	)
	.unwrap();
	let mut unbound = Command::new("unbound").args(["-d", "-c"]).arg(dir.join("conf")).spawn().unwrap();
	while TcpStream::connect(local(doh)).await.is_err() {
		assert_eq!(unbound.try_wait().unwrap(), None);
		sleep(Duration::from_millis(20)).await;
	}
	for r in [format!("127.0.0.1:{plain}"), format!("tcp://127.0.0.1:{plain}"), format!("tls://127.0.0.1:{dot}"), format!("tls://{RESOLVER}:{dot}"), format!("https://127.0.0.1:{doh}/dns-query"), format!("https://{RESOLVER}:{doh}/dns-query")] {
		assert_eq!(ask_for(NAME, &[&r], Some(plain)).await.0, both(), "{r}");
		assert_eq!(ask_for("none.example", &[&r], Some(plain)).await.0.unwrap_err().reason.cause, Cause::NoName, "{r}");
	}
	assert_eq!(reason(&format!("https://127.0.0.1:{doh}/elsewhere")).await, "http");
	unbound.kill().unwrap();
	unbound.wait().unwrap();
}
