// SPDX-License-Identifier: GPL-2.0-or-later
//! DNS over a stream: RFC 1035 4.2.2, RFC 7766. The format is the same within TLS, RFC 7858 3.3.

use super::until;
use crate::dial;
use crate::fault::{Cause, Fault};
use crate::message;
use crate::query::{Queries, Query};
use std::io;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

/// TCP without a preceding attempt over UDP.
pub async fn exchange(at: &[SocketAddr], end: Instant, queries: &mut Queries) -> Result<(), Fault> {
	let stream = dial::connect(at, end).await?;
	until(end, Cause::Silent, ask(stream, queries)).await
}

/// Both queries are sent at once, and the responses may arrive in any order, RFC 7766 6.2.1.1 and
/// 7.
pub async fn ask(mut stream: impl AsyncRead + AsyncWrite + Unpin, queries: &mut Queries) -> Result<(), Fault> {
	let silent = |e: io::Error| Fault::new(Cause::Silent, e);
	let out: Vec<u8> = queries.0.iter().filter(|q| q.open()).flat_map(|q| message::framed(&q.message)).collect();
	stream.write_all(&out).await.map_err(silent)?;
	stream.flush().await.map_err(silent)?;
	while !queries.all_answered() {
		let mut m = vec![0; stream.read_u16().await.map_err(silent)? as usize];
		stream.read_exact(&mut m).await.map_err(silent)?;
		let q: Option<&mut Query> = queries.0.iter_mut().find(|q| q.is_answered_by(&m));
		// RFC 7766 7: the ID and the question must match a query
		q.ok_or_else(|| Fault::new(Cause::Malformed, "response does not match a query"))?.take(&m)?;
	}
	Ok(())
}
