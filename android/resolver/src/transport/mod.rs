// SPDX-License-Identifier: GPL-2.0-or-later
//! Protocols for queries to a resolver. Each has its own file with a function that receives the
//! addresses of the resolver and the queries. To add a protocol, add a file, a variant of
//! `Protocol` and a line here.

mod https;
mod plain;
mod stream;
mod tls;

use crate::endpoint::{Endpoint, Protocol};
use crate::fault::{Cause, Fault};
use crate::query::Queries;
use std::net::SocketAddr;
use std::path::Path;
use tokio::time::{Instant, timeout_at};

/// `at` contains the addresses of the resolver, `roots` is the directory of trusted certificates.
/// After `end`, the error of the current step is returned.
pub async fn exchange(resolver: &Endpoint, at: &[SocketAddr], roots: &Path, end: Instant, queries: &mut Queries) -> Result<(), Fault> {
	match &resolver.protocol {
		Protocol::Udp => plain::exchange(at, end, queries).await,
		Protocol::Tcp => stream::exchange(at, end, queries).await,
		Protocol::Tls => tls::exchange(&resolver.host, at, roots, end, queries).await,
		Protocol::Https { path } => https::exchange(resolver, path, at, roots, end, queries).await,
	}
}

/// Unencrypted, for the bootstrap resolver.
pub async fn plain(at: SocketAddr, end: Instant, queries: &mut Queries) -> Result<(), Fault> {
	plain::exchange(&[at], end, queries).await
}

/// Runs a step. It fails with `cause` on timeout.
async fn until<T>(end: Instant, cause: Cause, step: impl Future<Output = Result<T, Fault>>) -> Result<T, Fault> {
	timeout_at(end, step).await.unwrap_or_else(|_| Err(Fault::new(cause, "timed out")))
}
