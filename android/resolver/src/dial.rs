// SPDX-License-Identifier: GPL-2.0-or-later
//! Connects to the resolver, directly: neither the app nor the user of the module's client is
//! routed by this program.

use crate::fault::{Cause, Fault};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};

/// RFC 8305 5: the next address does not wait for the one before, which may lead nowhere.
const NEXT: Duration = Duration::from_millis(250);

/// The first connection that is made.
pub async fn connect(addresses: &[SocketAddr], end: Instant) -> Result<TcpStream, Fault> {
	let unreachable = |why: String| Fault::new(Cause::Unreachable, why);
	match timeout_at(end, race(addresses)).await {
		Ok(Ok(stream)) => {
			_ = stream.set_nodelay(true);
			Ok(stream)
		}
		Ok(Err(why)) => Err(unreachable(why)),
		Err(_) => Err(unreachable("timed out".into())),
	}
}

async fn race(addresses: &[SocketAddr]) -> Result<TcpStream, String> {
	let mut rest = addresses.iter();
	let mut attempts = JoinSet::new();
	let mut why = "no address".to_string();
	loop {
		if let Some(&to) = rest.next() {
			attempts.spawn(TcpStream::connect(to));
		} else if attempts.is_empty() {
			return Err(why);
		}
		let wait = if rest.len() > 0 { NEXT } else { Duration::MAX };
		match timeout(wait, attempts.join_next()).await {
			Ok(Some(Ok(Ok(stream)))) => return Ok(stream),
			Ok(Some(Ok(Err(e)))) => why = e.to_string(),
			_ => {}
		}
	}
}
