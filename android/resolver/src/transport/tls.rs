// SPDX-License-Identifier: GPL-2.0-or-later
//! DNS over TLS: RFC 7858, and only with a certificate that proves who it is, the Strict Privacy
//! of RFC 8310 5. There is no way around that, and nothing else is tried instead.

use super::{stream, until};
use crate::dial;
use crate::endpoint::Host;
use crate::fault::{Cause, Fault};
use crate::message;
use crate::query::Queries;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{AlertDescription, CertificateError, ClientConfig, Error, RootCertStore};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

pub async fn exchange(host: &Host, at: &[SocketAddr], roots: &Path, end: Instant, queries: &mut Queries) -> Result<(), Fault> {
	let stream = connect(host, at, roots, &[], end).await?;
	for q in &mut queries.0 {
		message::pad(&mut q.message);
	}
	until(end, Cause::Silent, stream::ask(stream, queries)).await
}

/// `protocols` are for ALPN: RFC 7301.
pub async fn connect(host: &Host, at: &[SocketAddr], roots: &Path, protocols: &[&[u8]], end: Instant) -> Result<TlsStream<TcpStream>, Fault> {
	let roots = trusted(roots.into()).await?;
	let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
		.with_safe_default_protocol_versions()
		.map_err(|e| Fault::new(Cause::Tls, e))?
		.with_root_certificates(roots)
		.with_no_client_auth();
	config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
	let name = match host {
		Host::Address(ip) => ServerName::from(*ip),
		Host::Name(name) => ServerName::try_from(name.clone()).map_err(|e| Fault::new(Cause::Tls, e))?,
	};
	let stream = dial::connect(at, end).await?;
	let handshake = async { TlsConnector::from(Arc::new(config)).connect(name, stream).await.map_err(fault) };
	until(end, Cause::Tls, handshake).await
}

/// Read each time: the system updates them, and it takes a few milliseconds every few minutes.
async fn trusted(dir: PathBuf) -> Result<RootCertStore, Fault> {
	let read = move || -> io::Result<RootCertStore> {
		let mut roots = RootCertStore::empty();
		for file in std::fs::read_dir(&dir)? {
			let text = std::fs::read(file?.path())?;
			roots.add_parsable_certificates(CertificateDer::pem_slice_iter(&text).flatten());
		}
		Ok(roots)
	};
	let none = |why: String| Fault::new(Cause::Certificate, format!("failed to read trusted certificates: {why}"));
	match tokio::task::spawn_blocking(read).await {
		Ok(Ok(roots)) if !roots.is_empty() => Ok(roots),
		Ok(Ok(_)) => Err(none("empty directory".into())),
		Ok(Err(e)) => Err(none(e.to_string())),
		Err(e) => Err(none(e.to_string())),
	}
}

fn fault(e: io::Error) -> Fault {
	let cause = match e.get_ref().and_then(|e| e.downcast_ref()) {
		Some(Error::InvalidCertificate(why)) => match why {
			CertificateError::Expired | CertificateError::ExpiredContext { .. } => Cause::CertificateExpired,
			CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => Cause::CertificateEarly,
			CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => Cause::CertificateName,
			_ => Cause::Certificate,
		},
		// RFC 7301 3.2: the server has none of the protocols
		Some(Error::AlertReceived(AlertDescription::NoApplicationProtocol)) => Cause::Http,
		_ => Cause::Tls,
	};
	match cause {
		// it would say what the address is
		Cause::CertificateName => Fault::new(cause, "certificate for another name"),
		_ => Fault::new(cause, e),
	}
}
