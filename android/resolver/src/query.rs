// SPDX-License-Identifier: GPL-2.0-or-later
//! The two queries for the addresses of a name, and what has come back. A transport may be
//! interrupted at any time: what it has taken in by then counts.

use crate::fault::{Cause, Fault};
use crate::lookup::Found;
use crate::message::{self, A, AAAA, Answer};
use std::net::IpAddr;

pub struct Query {
	pub message: Vec<u8>,
	answer: Option<(u8, Answer)>,
}

const NOERROR: u8 = 0;
const NXDOMAIN: u8 = 3;

impl Query {
	pub fn open(&self) -> bool {
		self.answer.is_none()
	}

	/// Whether `m` answers this query, over a transport that carries answers to other queries too.
	pub fn is_answered_by(&self, m: &[u8]) -> bool {
		m.get(..2) == Some(&self.message[..2]) && message::answers(m, &self.message)
	}

	pub fn take(&mut self, m: &[u8]) -> Result<(), Fault> {
		let answer = message::read(m).ok_or_else(|| Fault::new(Cause::Malformed, "invalid response"))?;
		self.answer = Some((m[3] & 15, answer));
		Ok(())
	}
}

/// IPv6 first, as RFC 6724 has it.
pub struct Queries(pub [Query; 2]);

impl Queries {
	/// None if it cannot be a name.
	pub fn new(name: &str) -> Option<Queries> {
		let query = |kind| Some(Query { message: message::query(random_id(), name, kind)?, answer: None });
		Some(Queries([query(AAAA)?, query(A)?]))
	}

	pub fn all_answered(&self) -> bool {
		!self.0.iter().any(Query::open)
	}

	fn answers(&self) -> impl Iterator<Item = &(u8, Answer)> {
		self.0.iter().filter_map(|q| q.answer.as_ref())
	}

	pub fn has_address(&self) -> bool {
		self.answers().any(|(_, a)| a.addresses.iter().any(usable))
	}

	/// `ended` is how the transport did.
	pub fn outcome(&self, ended: Result<(), Fault>) -> Result<Found, Fault> {
		if self.has_address() {
			let with = || self.answers().filter(|(_, a)| !a.addresses.is_empty());
			let addresses = with().flat_map(|(_, a)| a.addresses.iter().filter(|a| usable(a)).copied()).collect();
			return Ok(Found { addresses, ttl: with().map(|(_, a)| a.ttl).min().unwrap_or(0) });
		}
		if let Some((rcode, _)) = self.answers().find(|(rcode, _)| ![NOERROR, NXDOMAIN].contains(rcode)) {
			return Err(Fault::new(Cause::Refused, format!("RCODE {rcode}")));
		}
		if self.answers().any(|(rcode, _)| *rcode == NXDOMAIN) {
			return Err(Fault::new(Cause::NoName, "NXDOMAIN"));
		}
		ended?;
		Err(match self.all_answered() {
			true => Fault::new(Cause::NoAddress, "no A or AAAA record"),
			false => Fault::new(Cause::Silent, "no response"),
		})
	}
}

/// Resolvers that block a name say that it is at 0.0.0.0, which would be this phone.
fn usable(ip: &IpAddr) -> bool {
	!ip.is_unspecified()
}

/// RFC 5452 9.2: one that nobody can guess.
fn random_id() -> u16 {
	let mut id = [0; 2];
	// SAFETY: it writes the two bytes that it is given
	let got = unsafe { libc::getrandom(id.as_mut_ptr().cast(), id.len(), 0) };
	assert_eq!(got, 2, "getrandom");
	u16::from_ne_bytes(id)
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The response to a query with this RCODE and these records.
	fn respond(q: &Query, rcode: u8, records: &[(u16, &[u8])]) -> Vec<u8> {
		let mut m = q.message.clone();
		m[2] |= 0x80;
		m[3] = 0x80 | rcode;
		m[7] = records.len() as u8;
		for (kind, data) in records {
			m.extend([0xc0, 12]);
			m.extend(kind.to_be_bytes());
			m.extend([0, 1, 0, 0, 0, 60]);
			m.extend((data.len() as u16).to_be_bytes());
			m.extend(*data);
		}
		m
	}

	type Reply<'a> = Option<(u8, &'a [(u16, &'a [u8])])>;

	fn outcome(replies: [Reply; 2], ended: Result<(), Fault>) -> Result<Vec<IpAddr>, Cause> {
		let mut q = Queries::new("example.com").unwrap();
		for (q, reply) in q.0.iter_mut().zip(replies) {
			if let Some((rcode, records)) = reply {
				let m = respond(q, rcode, records);
				assert!(q.is_answered_by(&m));
				q.take(&m).unwrap();
			}
		}
		q.outcome(ended).map(|f| f.addresses).map_err(|f| f.reason.cause)
	}

	#[test]
	fn results_of_both_queries_are_combined() {
		let six: &[(u16, &[u8])] = &[(AAAA, &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])];
		let four: &[(u16, &[u8])] = &[(A, &[192, 0, 2, 1])];
		let zero: &[(u16, &[u8])] = &[(A, &[0, 0, 0, 0])];
		let (a6, a4): (IpAddr, IpAddr) = ("2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap());
		let lost = || Err(Fault::new(Cause::Silent, ""));
		assert_eq!(outcome([Some((0, six)), Some((0, four))], Ok(())), Ok(vec![a6, a4]));
		assert_eq!(outcome([Some((0, &[])), Some((0, four))], Ok(())), Ok(vec![a4]));
		// one is enough, whatever became of the other
		assert_eq!(outcome([None, Some((0, four))], lost()), Ok(vec![a4]));
		assert_eq!(outcome([Some((2, &[])), Some((0, four))], Ok(())), Ok(vec![a4]));
		assert_eq!(outcome([Some((0, &[])), Some((0, &[]))], Ok(())), Err(Cause::NoAddress));
		assert_eq!(outcome([Some((0, &[])), Some((0, zero))], Ok(())), Err(Cause::NoAddress));
		assert_eq!(outcome([Some((3, &[])), Some((3, &[]))], Ok(())), Err(Cause::NoName));
		assert_eq!(outcome([Some((3, &[])), None], lost()), Err(Cause::NoName));
		assert_eq!(outcome([Some((2, &[])), Some((5, &[]))], Ok(())), Err(Cause::Refused));
		assert_eq!(outcome([Some((0, &[])), Some((5, &[]))], Ok(())), Err(Cause::Refused));
		// half an answer does not say that there is no address
		assert_eq!(outcome([Some((0, &[])), None], lost()), Err(Cause::Silent));
		assert_eq!(outcome([None, None], Err(Fault::new(Cause::Unreachable, ""))), Err(Cause::Unreachable));
	}

	#[test]
	fn responses_must_match_the_id() {
		let q = Queries::new("example.com").unwrap();
		let mut m = respond(&q.0[0], 0, &[]);
		assert!(!q.0[1].is_answered_by(&m), "another type");
		m[1] ^= 1;
		assert!(!q.0[0].is_answered_by(&m));
		assert!(!q.0[0].is_answered_by(&[]) && !q.0[0].is_answered_by(&m[..7]));
	}
}
