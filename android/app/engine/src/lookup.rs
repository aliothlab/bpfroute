// SPDX-License-Identifier: GPL-2.0-or-later
//! Asks a resolver that the user has chosen for the address of the server. It is asked without
//! the proxy, which cannot be there before.

use crate::server::random;
use resolver::message;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

const PORT: u16 = 53;
const PATIENCE: [Duration; 2] = [Duration::from_millis(1000), Duration::from_millis(1500)];
const TCP: Duration = Duration::from_millis(2500);

/// Seconds, also those in which the phone sleeps.
pub fn clock() -> u64 {
	let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
	// SAFETY: it writes to t alone
	unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
	t.tv_sec as u64
}

/// The IPv6 addresses first, as RFC 6724 has it, and for how many seconds they are good. None if
/// the resolver does not answer, or there is no such name.
pub async fn look_up(resolver: IpAddr, name: &str) -> Option<(Vec<IpAddr>, u32)> {
	let (six, four) = tokio::join!(ask(resolver, name, message::AAAA), ask(resolver, name, message::A));
	let found: Vec<_> = [six, four].into_iter().flatten().filter(|a| !a.addresses.is_empty()).collect();
	let ttl = found.iter().map(|a| a.ttl).min()?;
	Some((found.into_iter().flat_map(|a| a.addresses).collect(), ttl))
}

async fn ask(resolver: IpAddr, name: &str, kind: u16) -> Option<message::Answer> {
	let q = message::query(random() as u16, name, kind)?;
	for patience in PATIENCE {
		match timeout(patience, by_udp(resolver, &q)).await {
			Ok(Ok(m)) if message::truncated(&m) => break,
			Ok(Ok(m)) => return message::read(&m),
			// at once when there is no way to it
			Ok(Err(_)) | Err(_) => {}
		}
	}
	message::read(&timeout(TCP, by_tcp(resolver, &q)).await.ok()?.ok()?)
}

async fn by_udp(resolver: IpAddr, q: &[u8]) -> io::Result<Vec<u8>> {
	let any: IpAddr = if resolver.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
	let s = UdpSocket::bind((any, 0)).await?;
	s.connect((resolver, PORT)).await?;
	s.send(q).await?;
	let mut m = vec![0; 4096];
	loop {
		let n = s.recv(&mut m).await?;
		if m[..2] == q[..2] && message::answers(&m[..n], q) {
			m.truncate(n);
			return Ok(m);
		}
	}
}

async fn by_tcp(resolver: IpAddr, q: &[u8]) -> io::Result<Vec<u8>> {
	let mut s = TcpStream::connect((resolver, PORT)).await?;
	s.write_all(&message::framed(q)).await?;
	let mut m = vec![0; s.read_u16().await? as usize];
	s.read_exact(&mut m).await?;
	if message::answers(&m, q) { Ok(m) } else { Err(io::ErrorKind::InvalidData.into()) }
}
