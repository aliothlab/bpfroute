// SPDX-License-Identifier: GPL-2.0-or-later
//! Selects the resolvers for a name: those configured by the user, or that of the network. There is
//! no fallback from one to the other.

use crate::endpoint::{Endpoint, Host};
use crate::fault::{Cause, Fault};
use crate::query::Queries;
use crate::transport;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

/// CA certificates trusted by apps on Android, see `defaultCaCertsSystemDir` in
/// `TrustedCertificateStore.java`.
#[cfg(target_os = "android")]
pub const ROOTS: &str = "/apex/com.android.conscrypt/cacerts";
#[cfg(not(target_os = "android"))]
pub const ROOTS: &str = "/etc/ssl/certs";

/// Timeout for each resolver. The system queries the second resolver of the network after 5 s, so
/// it must be longer.
const LIMIT: Duration = Duration::from_secs(7);

/// The resolvers to use. The default is the resolver of the network.
#[derive(Clone, Debug, Default)]
pub struct Via {
	/// The next one is only used if the previous one has failed.
	pub resolvers: Vec<Endpoint>,
	/// Resolves the host names of `resolvers`. Always an address, so that there is no recursion.
	pub bootstrap: Option<SocketAddr>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Found {
	/// Not empty. IPv6 first.
	pub addresses: Vec<IpAddr>,
	/// In seconds. 0 if resolved by the system, which has its own cache and does not provide the
	/// TTL.
	pub ttl: u32,
}

/// Resolves `name`. `roots` is the directory of trusted certificates, `ROOTS` except in tests.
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
