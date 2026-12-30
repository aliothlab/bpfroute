// SPDX-License-Identifier: GPL-2.0-or-later
//! Reasons why a name could not be resolved. Each has a word for which the app has a text.

use std::fmt;

macro_rules! causes {
	($($(#[$doc:meta])* $name:ident = $word:literal,)*) => {
		#[derive(Clone, Copy, Debug, PartialEq, Eq)]
		pub enum Cause {
			$($(#[$doc])* $name,)*
		}

		impl Cause {
			pub const ALL: &[Cause] = &[$(Cause::$name,)*];

			pub fn word(self) -> &'static str {
				match self {
					$(Cause::$name => $word,)*
				}
			}
		}
	};
}

causes! {
	/// No connection to the resolver.
	Unreachable = "unreachable",
	/// The TLS handshake failed for a reason other than the certificate.
	Tls = "tls",
	/// Not signed by a trusted CA, or invalid for another reason.
	Certificate = "certificate",
	/// Valid, but for another name or address.
	CertificateName = "certificate-name",
	/// Expired according to the clock of the phone.
	CertificateExpired = "certificate-expired",
	/// Not yet valid according to the clock of the phone.
	CertificateEarly = "certificate-early",
	/// Not a valid response for DNS over HTTPS, RFC 8484.
	Http = "http",
	/// Connected, but no response.
	Silent = "silent",
	/// The resolver returned an error, such as SERVFAIL or REFUSED.
	Refused = "refused",
	/// The response is invalid.
	Malformed = "malformed",
	/// NXDOMAIN
	NoName = "no-name",
	/// The name exists, but has no address.
	NoAddress = "no-address",
	/// The system could not resolve the name. It does not provide a reason.
	Unresolved = "unresolved",
}

/// Reported to the app as `silent`, or `bootstrap.silent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reason {
	/// The host name of the resolver could not be resolved.
	pub bootstrap: bool,
	pub cause: Cause,
}

impl fmt::Display for Reason {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "{}{}", if self.bootstrap { "bootstrap." } else { "" }, self.cause.word())
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
	pub reason: Reason,
	/// For the log. Does not contain names or addresses.
	pub detail: String,
}

impl Fault {
	pub(crate) fn new(cause: Cause, detail: impl fmt::Display) -> Fault {
		Fault { reason: Reason { bootstrap: false, cause }, detail: detail.to_string() }
	}

	pub(crate) fn of_bootstrap(mut self) -> Fault {
		self.reason.bootstrap = true;
		self
	}
}

impl fmt::Display for Fault {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "{}: {}", self.reason, self.detail)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn every_cause_has_a_unique_word() {
		for (i, a) in Cause::ALL.iter().enumerate() {
			assert!(a.word().bytes().all(|c| c.is_ascii_lowercase() || c == b'-'));
			assert!(Cause::ALL[..i].iter().all(|b| b.word() != a.word()));
		}
	}
}
