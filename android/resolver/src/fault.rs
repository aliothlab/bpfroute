// SPDX-License-Identifier: GPL-2.0-or-later
//! Why a name has no address: the step that failed, as a word that the app has a text for.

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
	/// Connected, but the TLS handshake failed for another reason than the certificate.
	Tls = "tls",
	/// Signed by nobody that the system trusts, or not valid in another way.
	Certificate = "certificate",
	/// Valid, but for another name or address.
	CertificateName = "certificate-name",
	/// By the clock of the phone it has expired.
	CertificateExpired = "certificate-expired",
	/// By the clock of the phone it is not valid yet.
	CertificateEarly = "certificate-early",
	/// The answer is not one of DNS over HTTPS: RFC 8484.
	Http = "http",
	/// Connected, and no answer came.
	Silent = "silent",
	/// The resolver reports an error, such as SERVFAIL or REFUSED.
	Refused = "refused",
	/// The answer cannot be read.
	Malformed = "malformed",
	/// NXDOMAIN
	NoName = "no-name",
	/// The name exists, but has no address.
	NoAddress = "no-address",
	/// The system could not resolve it, and does not say why.
	Unresolved = "unresolved",
}

/// What the app is told: `silent`, or `bootstrap.silent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reason {
	/// It was the name of the resolver itself that could not be resolved.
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
	/// For the log. It has neither the name nor an address in it.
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
	fn every_cause_has_a_word_of_its_own() {
		for (i, a) in Cause::ALL.iter().enumerate() {
			assert!(a.word().bytes().all(|c| c.is_ascii_lowercase() || c == b'-'));
			assert!(Cause::ALL[..i].iter().all(|b| b.word() != a.word()));
		}
	}
}
