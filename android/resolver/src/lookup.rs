// SPDX-License-Identifier: GPL-2.0-or-later
//! Who is asked for the address of a name. Those whom the user has chosen, or the resolver of
//! the network, but never the one in place of the other.

use crate::endpoint::{Endpoint, Host};
use crate::fault::{Cause, Fault};
use crate::query::Queries;
use crate::transport;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

/// What apps trust on Android: `TrustedCertificateStore.java`, `defaultCaCertsSystemDir`.
#[cfg(target_os = "android")]
pub const ROOTS: &str = "/apex/com.android.conscrypt/cacerts";
#[cfg(not(target_os = "android"))]
pub const ROOTS: &str = "/etc/ssl/certs";

/// For each resolver, with all that it takes to ask it. The system asks the second resolver of the
/// network after 5 s, and that answer is still to be had.
const LIMIT: Duration = Duration::from_secs(7);

/// Who is asked. Without anybody, it is the resolver of the network.
#[derive(Clone, Debug, Default)]
pub struct Via {
	/// The next one is asked only if the one before cannot answer.
	pub resolvers: Vec<Endpoint>,
	/// Asked for the addresses of a resolver that has a name. An address itself, so that this ends.
	pub bootstrap: Option<SocketAddr>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Found {
	/// At least one. IPv6 first.
	pub addresses: Vec<IpAddr>,
	/// Seconds. 0 from the system, which does not tell and has a cache.
	pub ttl: u32,
}

/// The addresses of `name`. `roots` is the directory of the certificates to trust, `ROOTS` but
/// in tests.
pub async fn look_up(name: &str, via: &Via, roots: &Path) -> Result<Found, Fault> {
	let mut last = None;
	for resolver in &via.resolvers {
		match ask(name, resolver, via.bootstrap, roots).await {
			Err(fault) if fault.reason.bootstrap || !matches!(fault.reason.cause, Cause::NoName | Cause::NoAddress) => last = Some(fault),
			known => return known,
		}
	}
	match last {
		Some(fault) => Err(fault),
		None => by_system(name, Instant::now() + LIMIT).await,
	}
}

async fn ask(name: &str, resolver: &Endpoint, bootstrap: Option<SocketAddr>, roots: &Path) -> Result<Found, Fault> {
	let end = Instant::now() + LIMIT;
	let at = match &resolver.host {
		Host::Address(ip) => vec![*ip],
		Host::Name(host) => by_bootstrap(host, bootstrap, end).await.map_err(Fault::of_bootstrap)?,
	};
	let at: Vec<_> = at.into_iter().map(|ip| SocketAddr::new(ip, resolver.port)).collect();
	let mut queries = queries(name)?;
	let ended = transport::exchange(resolver, &at, roots, end, &mut queries).await;
	queries.outcome(ended)
}

async fn by_bootstrap(host: &str, bootstrap: Option<SocketAddr>, end: Instant) -> Result<Vec<IpAddr>, Fault> {
	let Some(at) = bootstrap else { return Ok(by_system(host, end).await?.addresses) };
	let mut queries = queries(host)?;
	let ended = transport::plain(at, end, &mut queries).await;
	Ok(queries.outcome(ended)?.addresses)
}

fn queries(name: &str) -> Result<Queries, Fault> {
	Queries::new(name).ok_or_else(|| Fault::new(Cause::NoName, "invalid name"))
}

async fn by_system(name: &str, end: Instant) -> Result<Found, Fault> {
	let unresolved = |why: String| Fault::new(Cause::Unresolved, why);
	let found = timeout_at(end, tokio::net::lookup_host((name, 0))).await;
	let found = found.map_err(|_| unresolved("timed out".into()))?;
	let addresses: Vec<_> = found.map_err(|e| unresolved(e.to_string()))?.map(|a| a.ip()).filter(|ip| !ip.is_unspecified()).collect();
	if addresses.is_empty() {
		return Err(Fault::new(Cause::NoAddress, "no address"));
	}
	Ok(Found { addresses, ttl: 0 })
}
