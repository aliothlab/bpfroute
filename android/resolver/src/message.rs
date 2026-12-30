// SPDX-License-Identifier: GPL-2.0-or-later
//! Encodes and decodes the required parts of DNS messages: RFC 1035 4, RFC 2308 5.

use std::net::IpAddr;

const HEADER: usize = 12;
pub const A: u16 = 1;
const SOA: u16 = 6;
pub const AAAA: u16 = 28;
const OPT: u16 = 41;
const REFUSED: u8 = 5;

pub struct Answer {
	/// In seconds.
	pub ttl: u32,
	pub addresses: Vec<IpAddr>,
	/// Positions of the TTLs, which are set to 0 for the system, see `dns.rs`.
	ttls: Vec<usize>,
}

fn u16_at(m: &[u8], at: usize) -> Option<u16> {
	Some(u16::from_be_bytes(m.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(m: &[u8], at: usize) -> Option<u32> {
	Some(u32::from_be_bytes(m.get(at..at + 4)?.try_into().ok()?))
}

/// Returns the end of the name at `at`.
fn skip(m: &[u8], mut at: usize) -> Option<usize> {
	loop {
		match *m.get(at)? {
			0 => return Some(at + 1),
			n if n < 64 => at += n as usize + 1,
			n if n >= 192 => return Some(at + 2),
			_ => return None,
		}
	}
}

/// Returns None if the name is invalid.
pub fn query(id: u16, name: &str, kind: u16) -> Option<Vec<u8>> {
	let mut m = id.to_be_bytes().to_vec();
	// recursion desired, one question
	m.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
	for label in name.strip_suffix('.').unwrap_or(name).split('.') {
		if !(1..64).contains(&label.len()) || !label.is_ascii() {
			return None;
		}
		m.push(label.len() as u8);
		m.extend(label.bytes());
	}
	m.push(0);
	m.extend(kind.to_be_bytes());
	m.extend([0, 1]);
	(m.len() <= HEADER + 255 + 4).then_some(m)
}

/// Padding hides the length of the name in an encrypted query, RFC 8467 4.1.
const BLOCK: usize = 128;
/// RFC 7830
const PADDING: u16 = 12;
/// Maximum size of a UDP response. Has no effect with other protocols, but is required, RFC 6891
/// 6.2.3.
const PAYLOAD: u16 = 1232;

/// Adds an OPT record to a query without one, so that its length is a multiple of `BLOCK`.
pub fn pad(q: &mut Vec<u8>) {
	// the root, type, class, TTL, length, and the header of the option
	let with = q.len() + 1 + 2 + 2 + 4 + 2 + 4;
	let padding = with.next_multiple_of(BLOCK) - with;
	q[11] = 1;
	q.push(0);
	for n in [OPT, PAYLOAD, 0, 0, padding as u16 + 4, PADDING, padding as u16] {
		q.extend(n.to_be_bytes());
	}
	q.resize(q.len() + padding, 0);
}

/// Adds the length for TCP, RFC 1035 4.2.2.
pub fn framed(m: &[u8]) -> Vec<u8> {
	[&(m.len() as u16).to_be_bytes(), m].concat()
}

/// Returns the name of a valid query with one question. Compressed names are not supported.
pub fn question(m: &[u8]) -> Option<String> {
	// a response, or not a standard query
	if m.get(2)? & 0xf8 != 0 || u16_at(m, 4)? != 1 {
		return None;
	}
	asked(m).map(|(name, _)| name)
}

fn asked(m: &[u8]) -> Option<(String, usize)> {
	let mut name = String::new();
	let mut at = HEADER;
	loop {
		let n = *m.get(at)? as usize;
		at += 1;
		if n == 0 {
			break;
		}
		if n >= 64 || name.len() + n > 254 {
			return None;
		}
		let label = m.get(at..at + n)?;
		if !name.is_empty() {
			name.push('.');
		}
		// characters that are not valid in host names are replaced
		name.extend(label.iter().map(|c| if c.is_ascii_graphic() { c.to_ascii_lowercase() as char } else { '?' }));
		at += n;
	}
	(m.len() >= at + 4).then_some((name, at + 4))
}

/// Whether `m` is a response to the query `q`. The ID is not compared.
pub fn answers(m: &[u8], q: &[u8]) -> bool {
	let Some((_, end)) = asked(q) else { return false };
	m.len() >= end && m[2] & 0x80 != 0 && m[4..6] == q[4..6] && m[HEADER..end].eq_ignore_ascii_case(&q[HEADER..end])
}

/// Decodes a response. Returns None if it is invalid.
pub fn read(m: &[u8]) -> Option<Answer> {
	let count = |i| u16_at(m, i).map(usize::from);
	let (answers, authority, more) = (count(6)?, count(8)?, count(10)?);
	let (_, mut at) = asked(m)?;
	let mut a = Answer { ttl: u32::MAX, addresses: Vec::new(), ttls: Vec::new() };
	for i in 0..answers + authority + more {
		at = skip(m, at)?;
		let (kind, ttl, len) = (u16_at(m, at)?, u32_at(m, at + 4)?, u16_at(m, at + 8)? as usize);
		let data = m.get(at + 10..at + 10 + len)?;
		if kind != OPT {
			a.ttls.push(at + 4);
			a.ttl = a.ttl.min(ttl);
		}
		if i < answers {
			match kind {
				A => a.addresses.extend(<[u8; 4]>::try_from(data).map(IpAddr::from)),
				AAAA => a.addresses.extend(<[u8; 16]>::try_from(data).map(IpAddr::from)),
				_ => {}
			}
		} else if kind == SOA {
			a.ttl = a.ttl.min(u32_at(data, len.checked_sub(4)?)?);
		}
		at += 10 + len;
	}
	// RFC 2181 8: a TTL with the most significant bit set is treated as 0
	if a.ttls.is_empty() || a.ttl > i32::MAX as u32 {
		a.ttl = 0;
	}
	Some(a)
}

impl Answer {
	pub fn clear_ttls(&self, m: &mut [u8]) {
		for &at in &self.ttls {
			m[at..at + 4].fill(0);
		}
	}
}

/// Whether the response can be cached: NOERROR or NXDOMAIN, and not truncated.
pub fn lasting(m: &[u8]) -> bool {
	m[2] & 2 == 0 && matches!(m[3] & 15, 0 | 3)
}

pub fn truncated(m: &[u8]) -> bool {
	m[2] & 2 != 0
}

/// Response for an app that is blocked.
pub fn refusal(q: &[u8]) -> Vec<u8> {
	let end = asked(q).map_or(HEADER, |(_, end)| end);
	let mut m = q[..end].to_vec();
	// set QR and RA, keep the opcode and RD
	m[2] = m[2] & 0x79 | 0x80;
	m[3] = 0x80 | REFUSED;
	m[6..HEADER].fill(0);
	if end == HEADER {
		m[4..6].fill(0);
	}
	m
}

#[cfg(test)]
mod tests {
	use super::*;

	fn query(name: &str, kind: u16) -> Vec<u8> {
		super::query(0x1234, name, kind).unwrap()
	}

	/// `records`: type, TTL, data, and section, 0 for answer and 1 for authority.
	fn response(q: &[u8], rcode: u8, records: &[(u16, u32, &[u8], usize)]) -> Vec<u8> {
		let mut m = q.to_vec();
		m[2] |= 0x80;
		m[3] = 0x80 | rcode;
		for (kind, ttl, data, section) in records {
			m[7 + section * 2] += 1;
			m.extend([0xc0, 12]);
			m.extend(kind.to_be_bytes());
			m.extend([0, 1]);
			m.extend(ttl.to_be_bytes());
			m.extend((data.len() as u16).to_be_bytes());
			m.extend(*data);
		}
		m
	}

	#[test]
	fn a_query_contains_the_name() {
		assert_eq!(question(&query("Example.COM", A)).as_deref(), Some("example.com"));
		assert_eq!(question(&query("example.com.", A)).as_deref(), Some("example.com"));
		assert_eq!(question(&[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1]).as_deref(), Some(""));
		for name in ["", ".", "a..b", &"x".repeat(64), &["abcdefg"; 40].join(".")] {
			assert_eq!(super::query(1, name, A), None, "{name}");
		}
		let mut m = query("example.com", A);
		assert_eq!(question(&m[..m.len() - 1]), None);
		m[2] |= 0x80;
		assert_eq!(question(&m), None);
		m[2] = 0;
		m[5] = 2;
		assert_eq!(question(&m), None);
	}

	#[test]
	fn padding_does_not_change_the_question() {
		for n in 1..60 {
			let q = query(&format!("{}.example.com", "x".repeat(n)), A);
			let mut p = q.clone();
			pad(&mut p);
			assert_eq!((p.len() % BLOCK, p[11]), (0, 1));
			assert_eq!((question(&p), &p[HEADER..q.len()]), (question(&q), &q[HEADER..]));
			// a single option that extends to the end of the record
			let opt = &p[q.len()..];
			assert_eq!(opt[..3], [0, 0, 41]);
			assert_eq!(u16_at(opt, 9).unwrap() as usize, opt.len() - 11);
			assert_eq!((u16_at(opt, 11), u16_at(opt, 13).unwrap() as usize), (Some(PADDING), opt.len() - 15));
			let mut m = p.clone();
			m[2] |= 0x80;
			assert!(answers(&m, &p) && read(&m).is_some());
		}
	}

	#[test]
	fn the_lowest_ttl_applies() {
		let q = query("example.com", A);
		let mut m = response(&q, 0, &[(5, 300, &[1, b'x', 0], 0), (A, 60, &[1, 2, 3, 4], 0), (AAAA, 90, &[0; 16], 0), (OPT, 0, &[], 0)]);
		assert!(answers(&m, &q) && lasting(&m));
		let a = read(&m).unwrap();
		assert_eq!((a.ttl, a.addresses.len(), a.addresses[0]), (60, 2, IpAddr::from([1, 2, 3, 4])));
		a.clear_ttls(&mut m);
		assert_eq!(read(&m).unwrap().ttl, 0);
	}

	#[test]
	fn negative_ttl_is_that_of_the_zone() {
		let q = query("none.example.com", A);
		let mut soa = vec![0; 22];
		soa[18..].copy_from_slice(&30u32.to_be_bytes());
		let m = response(&q, 3, &[(SOA, 900, &soa, 1)]);
		assert_eq!(read(&m).unwrap().ttl, 30);
		assert!(lasting(&m));
		// no SOA record, or an error
		assert_eq!(read(&response(&q, 3, &[])).unwrap().ttl, 0);
		assert!(!lasting(&response(&q, 2, &[])));
	}

	#[test]
	fn responses_must_match_the_question() {
		let q = query("example.com", A);
		assert!(!answers(&response(&query("example.org", A), 0, &[]), &q));
		assert!(!answers(&response(&query("example.com", AAAA), 0, &[]), &q));
		assert!(!answers(&q, &q));
		assert!(!answers(&[0; 5], &q));
	}

	#[test]
	fn a_refusal_matches_the_question() {
		let q = query("example.com", A);
		let m = refusal(&q);
		assert!(answers(&m, &q));
		assert_eq!((m[3] & 15, m.len()), (REFUSED, q.len()));
		assert_eq!(refusal(&q[..14]).len(), HEADER);
	}

	#[test]
	fn invalid_responses_do_not_panic() {
		let q = query("example.com", A);
		let m = response(&q, 0, &[(A, 60, &[1, 2, 3, 4], 0), (SOA, 9, &[1, 2], 1)]);
		assert!(read(&m).is_none());
		let mut n = 7u32;
		for _ in 0..500_000 {
			let mut m = m.clone();
			for _ in 0..3 {
				n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
				let i = (n >> 8) as usize % m.len();
				m[i] = (n >> 24) as u8;
			}
			m.truncate(n as usize % (m.len() + 1));
			question(&m);
			answers(&m, &q);
			if let Some(a) = read(&m) {
				a.clear_ttls(&mut m);
			}
			if m.len() >= HEADER {
				refusal(&m);
			}
		}
	}
}
