// SPDX-License-Identifier: GPL-2.0-or-later
//! How queries get to a resolver and answers back. Each protocol has a file, with one function
//! that takes the addresses of the resolver and the queries. A new one is a file, a variant of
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

/// `at` is where the resolver is, `roots` the directory of the certificates that are trusted.
/// The step that is under way at `end` is the one that has failed.
pub async fn exchange(resolver: &Endpoint, at: &[SocketAddr], roots: &Path, end: Instant, queries: &mut Queries) -> Result<(), Fault> {
	match &resolver.protocol {
		Protocol::Udp => plain::exchange(at, end, queries).await,
		Protocol::Tcp => stream::exchange(at, end, queries).await,
		Protocol::Tls => tls::exchange(&resolver.host, at, roots, end, queries).await,
		Protocol::Https { path } => https::exchange(resolver, path, at, roots, end, queries).await,
	}
}

/// Without any encryption, as a resolver is asked that has to be there before the others.
pub async fn plain(at: SocketAddr, end: Instant, queries: &mut Queries) -> Result<(), Fault> {
	plain::exchange(&[at], end, queries).await
}

/// A step, which fails with `cause` if it takes too long.
async fn until<T>(end: Instant, cause: Cause, step: impl Future<Output = Result<T, Fault>>) -> Result<T, Fault> {
	timeout_at(end, step).await.unwrap_or_else(|_| Err(Fault::new(cause, "timed out")))
}
