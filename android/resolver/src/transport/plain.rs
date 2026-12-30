// SPDX-License-Identifier: GPL-2.0-or-later
//! DNS over UDP, RFC 1035 4.2.1. If the response is truncated or missing, TCP is used.

use super::stream;
use crate::fault::Fault;
use crate::message;
use crate::query::Queries;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

/// Number of attempts, with the timeout of each.
const ATTEMPTS: u32 = 2;
const ATTEMPT: Duration = Duration::from_millis(1000);
/// Total timeout of TCP.
const TCP: Duration = Duration::from_millis(1500);

pub async fn exchange(at: &[SocketAddr], end: Instant, queries: &mut Queries) -> Result<(), Fault> {
	for &to in at {
		// on an error, such as port unreachable, TCP is tried as well
		_ = by_udp(to, queries).await;
	}
	if queries.has_address() || queries.all_answered() {
		return Ok(());
	}
	stream::exchange(at, end.min(Instant::now() + TCP), queries).await
}

async fn by_udp(to: SocketAddr, queries: &mut Queries) -> io::Result<()> {
	let any: IpAddr = if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
	let socket = UdpSocket::bind((any, 0)).await?;
	// only receive packets from this address
	socket.connect(to).await?;
	let mut m = [0; 4096];
	let mut cut = [false; 2];
	for _ in 0..ATTEMPTS {
		let wanted = |queries: &Queries, cut: [bool; 2]| [0, 1].map(|i| queries.0[i].open() && !cut[i]);
		for (q, wanted) in queries.0.iter().zip(wanted(queries, cut)) {
			if wanted {
				socket.send(&q.message).await?;
			}
		}
		let end = Instant::now() + ATTEMPT;
		while wanted(queries, cut).contains(&true) {
			let Ok(n) = timeout_at(end, socket.recv(&mut m)).await else { break };
			let m = &m[..n?];
			let Some(i) = queries.0.iter().position(|q| q.is_answered_by(m)) else { continue };
			if message::truncated(m) {
				cut[i] = true;
			} else {
				// ignore invalid packets, as they may be forged
				_ = queries.0[i].take(m);
			}
		}
	}
	Ok(())
}
