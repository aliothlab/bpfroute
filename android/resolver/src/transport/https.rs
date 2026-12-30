// SPDX-License-Identifier: GPL-2.0-or-later
//! DNS over HTTPS, RFC 8484, over HTTP/2: this is the minimum version recommended in section 5.2,
//! and some resolvers only support this version.

use super::{tls, until};
use crate::endpoint::Endpoint;
use crate::fault::{Cause, Fault};
use crate::message;
use crate::query::{Queries, Query};
use bytes::Bytes;
use h2::client::SendRequest;
use http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE};
use http::{Method, Request, StatusCode};
use std::future::pending;
use std::net::SocketAddr;
use std::path::Path;
use tokio::time::Instant;

const MESSAGE: &str = "application/dns-message";
/// Maximum length of a DNS message, RFC 1035 4.2.2.
const LONGEST: usize = 65535;

pub async fn exchange(resolver: &Endpoint, path: &str, at: &[SocketAddr], roots: &Path, end: Instant, queries: &mut Queries) -> Result<(), Fault> {
	let stream = tls::connect(&resolver.host, at, roots, &[b"h2"], end).await?;
	if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
		return Err(Fault::new(Cause::Http, "HTTP/2 is not supported"));
	}
	let port = if resolver.port == 443 { String::new() } else { format!(":{}", resolver.port) };
	let to = format!("https://{}{port}{path}", resolver.host);
	let ask = async {
		let (requests, connection) = h2::client::handshake(stream).await.map_err(broken)?;
		let [six, four] = &mut queries.0;
		let both = async { tokio::join!(ask(requests.clone(), &to, six), ask(requests.clone(), &to, four)) };
		tokio::select! {
			(six, four) = both => six.and(four),
			// drives the connection, the requests are notified when it ends
			() = async { _ = connection.await; pending().await } => unreachable!(),
		}
	};
	until(end, Cause::Silent, ask).await
}

/// The connection was closed before the response was complete, or the server does not use HTTP/2.
fn broken(e: h2::Error) -> Fault {
	Fault::new(if e.is_io() || e.is_go_away() { Cause::Silent } else { Cause::Http }, e)
}

async fn ask(requests: SendRequest<Bytes>, to: &str, q: &mut Query) -> Result<(), Fault> {
	// RFC 8484 4.1: an ID of 0 makes responses cacheable
	q.message[..2].fill(0);
	message::pad(&mut q.message);
	let request = Request::builder()
		.method(Method::POST)
		.uri(to)
		.header(ACCEPT, MESSAGE)
		.header(CONTENT_TYPE, MESSAGE)
		.header(CONTENT_LENGTH, q.message.len())
		.body(())
		.map_err(|e| Fault::new(Cause::Http, e))?;
	let (response, mut body) = requests.ready().await.map_err(broken)?.send_request(request, false).map_err(broken)?;
	body.send_data(Bytes::copy_from_slice(&q.message), true).map_err(broken)?;
	let (head, mut body) = response.await.map_err(broken)?.into_parts();
	if head.status != StatusCode::OK {
		return Err(Fault::new(Cause::Http, format!("status {}", head.status.as_u16())));
	}
	// RFC 9110 8.3.1: case-insensitive, and may have parameters
	let kind = head.headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).and_then(|v| v.split(';').next()).unwrap_or("").trim();
	if !kind.eq_ignore_ascii_case(MESSAGE) {
		return Err(Fault::new(Cause::Http, "unexpected content type"));
	}
	let mut m = Vec::new();
	while let Some(part) = body.data().await {
		let part = part.map_err(broken)?;
		if m.len() + part.len() > LONGEST {
			return Err(Fault::new(Cause::Malformed, "response too long"));
		}
		_ = body.flow_control().release_capacity(part.len());
		m.extend(part);
	}
	if !q.is_answered_by(&m) {
		return Err(Fault::new(Cause::Malformed, "response does not match the query"));
	}
	q.take(&m)
}
