// SPDX-License-Identifier: GPL-2.0-or-later
//! What is read from the interface, and the packets that are made here: refusals and UDP.

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
	IPV6_MIN_MTU, Icmpv4DstUnreachable, Icmpv4Packet, Icmpv4Repr, Icmpv6DstUnreachable, Icmpv6Packet, Icmpv6Repr, IpAddress, IpProtocol, IpRepr,
	Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};
use std::net::{IpAddr, SocketAddr};

const HOP_LIMIT: u8 = 64;
/// How much of a refused packet follows its own header: RFC 1812 4.3.2.3, RFC 4443 2.4.
const QUOTE_V4: usize = 576 - 20 - 8 - 20;
const QUOTE_V6: usize = IPV6_MIN_MTU - 40 - 8 - 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
	Tcp { syn: bool, ack: bool, rst: bool },
	Udp,
	Ping,
}

/// One that is well-formed, and has one sender and one receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
	pub kind: Kind,
	pub src: SocketAddr,
	pub dst: SocketAddr,
	/// Where the TCP, UDP or ICMP header starts.
	at: usize,
	end: usize,
}

/// None for what is dropped: fragments, other protocols, and what is broken or for many receivers.
pub fn read(p: &[u8]) -> Option<Head> {
	let (src, dst, protocol, at, end) = match p.first()? >> 4 {
		4 => {
			let ip = Ipv4Packet::new_checked(p).ok()?;
			if ip.more_frags() || ip.frag_offset() != 0 {
				return None;
			}
			(IpAddr::V4(ip.src_addr()), IpAddr::V4(ip.dst_addr()), ip.next_header(), ip.header_len() as usize, ip.total_len() as usize)
		}
		6 => {
			let ip = Ipv6Packet::new_checked(p).ok()?;
			let end = 40 + ip.payload_len() as usize;
			let (protocol, at) = transport(&p[..end], ip.next_header())?;
			(IpAddr::V6(ip.src_addr()), IpAddr::V6(ip.dst_addr()), protocol, at, end)
		}
		_ => return None,
	};
	if !single(src) || !single(dst) {
		return None;
	}
	let body = p.get(at..end)?;
	let (kind, sport, dport) = match protocol {
		IpProtocol::Tcp => {
			let t = TcpPacket::new_checked(body).ok()?;
			(Kind::Tcp { syn: t.syn(), ack: t.ack(), rst: t.rst() }, t.src_port(), t.dst_port())
		}
		IpProtocol::Udp => {
			let u = UdpPacket::new_checked(body).ok()?;
			(Kind::Udp, u.src_port(), u.dst_port())
		}
		// echo requests
		IpProtocol::Icmp if body.first() == Some(&8) => (Kind::Ping, 0, 0),
		IpProtocol::Icmpv6 if body.first() == Some(&128) => (Kind::Ping, 0, 0),
		_ => return None,
	};
	if kind != Kind::Ping && (sport == 0 || dport == 0) {
		return None;
	}
	Some(Head { kind, src: (src, sport).into(), dst: (dst, dport).into(), at, end })
}

fn single(a: IpAddr) -> bool {
	!a.is_unspecified() && !a.is_multicast() && a != IpAddr::from([255; 4])
}

/// Goes past the extension headers, of which the kernel itself writes hardly any.
fn transport(p: &[u8], mut next: IpProtocol) -> Option<(IpProtocol, usize)> {
	let mut at = 40;
	for _ in 0..8 {
		match next {
			IpProtocol::HopByHop | IpProtocol::Ipv6Route | IpProtocol::Ipv6Opts => {
				next = IpProtocol::from(*p.get(at)?);
				at += (*p.get(at + 1)? as usize + 1) * 8;
			}
			_ => return Some((next, at)),
		}
	}
	None
}

impl Head {
	pub fn payload<'a>(&self, p: &'a [u8]) -> &'a [u8] {
		match self.kind {
			Kind::Udp => UdpPacket::new_unchecked(&p[self.at..self.end]).payload(),
			_ => &[],
		}
	}
}

fn ip(src: IpAddr, dst: IpAddr, protocol: IpProtocol, len: usize) -> IpRepr {
	IpRepr::new(IpAddress::from(src), IpAddress::from(dst), protocol, len, HOP_LIMIT)
}

fn packet(ip: IpRepr, body: impl FnOnce(&mut [u8])) -> Vec<u8> {
	let mut p = vec![0; ip.buffer_len()];
	ip.emit(&mut p[..], &ChecksumCapabilities::default());
	body(&mut p[ip.header_len()..]);
	p
}

/// RFC 9293 3.10.7.1: the answer to a segment of a connection that does not exist.
pub fn reset(head: &Head, p: &[u8]) -> Option<Vec<u8>> {
	let t = TcpPacket::new_unchecked(&p[head.at..head.end]);
	if t.rst() {
		return None;
	}
	let (src, dst) = (head.dst.ip(), head.src.ip());
	let repr = TcpRepr {
		src_port: head.dst.port(),
		dst_port: head.src.port(),
		control: TcpControl::Rst,
		seq_number: if t.ack() { t.ack_number() } else { TcpSeqNumber(0) },
		ack_number: (!t.ack()).then(|| t.seq_number() + t.segment_len()),
		window_len: 0,
		window_scale: None,
		max_seg_size: None,
		sack_permitted: false,
		sack_ranges: [None; 3],
		timestamp: None,
		payload: &[],
	};
	Some(packet(ip(src, dst, IpProtocol::Tcp, repr.buffer_len()), |b| {
		repr.emit(&mut TcpPacket::new_unchecked(b), &src.into(), &dst.into(), &ChecksumCapabilities::default())
	}))
}

/// Tells the sender that it is not let through.
pub fn unreachable(head: &Head, p: &[u8]) -> Vec<u8> {
	let ping = head.kind == Kind::Ping;
	match (head.src.ip(), head.dst.ip()) {
		(IpAddr::V4(src), IpAddr::V4(dst)) => {
			let was = Ipv4Packet::new_unchecked(p);
			let from = was.header_len() as usize;
			let repr = Icmpv4Repr::DstUnreachable {
				reason: if ping { Icmpv4DstUnreachable::CommProhibited } else { Icmpv4DstUnreachable::PortUnreachable },
				header: Ipv4Repr { src_addr: src, dst_addr: dst, next_header: was.next_header(), payload_len: head.end - from, hop_limit: was.hop_limit() },
				data: &p[from..head.end.min(from + QUOTE_V4)],
			};
			packet(ip(dst.into(), src.into(), IpProtocol::Icmp, repr.buffer_len()), |b| {
				repr.emit(&mut Icmpv4Packet::new_unchecked(b), &ChecksumCapabilities::default())
			})
		}
		(IpAddr::V6(src), IpAddr::V6(dst)) => {
			let was = Ipv6Packet::new_unchecked(p);
			let repr = Icmpv6Repr::DstUnreachable {
				reason: if ping { Icmpv6DstUnreachable::AdminProhibit } else { Icmpv6DstUnreachable::PortUnreachable },
				header: Ipv6Repr { src_addr: src, dst_addr: dst, next_header: was.next_header(), payload_len: head.end - 40, hop_limit: was.hop_limit() },
				data: &p[40..head.end.min(40 + QUOTE_V6)],
			};
			packet(ip(dst.into(), src.into(), IpProtocol::Icmpv6, repr.buffer_len()), |b| {
				repr.emit(&dst, &src, &mut Icmpv6Packet::new_unchecked(b), &ChecksumCapabilities::default())
			})
		}
		_ => unreachable!("both are of one packet"),
	}
}

pub fn datagram(src: SocketAddr, dst: SocketAddr, data: &[u8]) -> Vec<u8> {
	let repr = UdpRepr { src_port: src.port(), dst_port: dst.port() };
	packet(ip(src.ip(), dst.ip(), IpProtocol::Udp, repr.header_len() + data.len()), |b| {
		repr.emit(
			&mut UdpPacket::new_unchecked(b),
			&src.ip().into(),
			&dst.ip().into(),
			data.len(),
			|to| to.copy_from_slice(data),
			&ChecksumCapabilities::default(),
		)
	})
}

#[cfg(test)]
mod tests {
	use super::*;

	const V4: (&str, &str) = ("198.18.0.1:40000", "203.0.113.7:443");
	const V6: (&str, &str) = ("[fd00::1]:40000", "[2001:db8::7]:443");

	fn at((a, b): (&str, &str)) -> (SocketAddr, SocketAddr) {
		(a.parse().unwrap(), b.parse().unwrap())
	}

	fn segment(ends: (&str, &str), control: TcpControl, ack: Option<i32>, data: &[u8]) -> Vec<u8> {
		let (src, dst) = at(ends);
		let repr = TcpRepr {
			src_port: src.port(),
			dst_port: dst.port(),
			control,
			seq_number: TcpSeqNumber(1000),
			ack_number: ack.map(TcpSeqNumber),
			window_len: 100,
			window_scale: None,
			max_seg_size: None,
			sack_permitted: false,
			sack_ranges: [None; 3],
			timestamp: None,
			payload: data,
		};
		packet(ip(src.ip(), dst.ip(), IpProtocol::Tcp, repr.buffer_len()), |b| {
			repr.emit(&mut TcpPacket::new_unchecked(b), &src.ip().into(), &dst.ip().into(), &ChecksumCapabilities::default())
		})
	}

	fn answer(p: &[u8]) -> TcpPacket<&[u8]> {
		let h = read(p).unwrap();
		TcpPacket::new_checked(&p[h.at..h.end]).unwrap()
	}

	#[test]
	fn a_datagram_is_read_back() {
		for ends in [V4, V6] {
			let (src, dst) = at(ends);
			let p = datagram(src, dst, b"hello");
			let h = read(&p).unwrap();
			assert_eq!((h.kind, h.src, h.dst, h.payload(&p)), (Kind::Udp, src, dst, &b"hello"[..]));
		}
	}

	#[test]
	fn a_syn_is_refused_with_its_number() {
		for ends in [V4, V6] {
			let p = segment(ends, TcpControl::Syn, None, b"");
			let r = reset(&read(&p).unwrap(), &p).unwrap();
			let t = answer(&r);
			assert!(t.rst() && t.ack());
			assert_eq!((t.seq_number().0, t.ack_number().0), (0, 1001));
			assert_eq!(read(&r).unwrap().src, at(ends).1);
			assert!(t.verify_checksum(&at(ends).1.ip().into(), &at(ends).0.ip().into()));
		}
	}

	#[test]
	fn a_segment_with_an_ack_is_refused_at_that_number() {
		let p = segment(V4, TcpControl::Psh, Some(77), b"abc");
		let r = reset(&read(&p).unwrap(), &p).unwrap();
		let t = answer(&r);
		assert!(t.rst() && !t.ack());
		assert_eq!(t.seq_number().0, 77);
	}

	#[test]
	fn a_reset_is_not_answered() {
		let p = segment(V4, TcpControl::Rst, Some(1), b"");
		assert_eq!(reset(&read(&p).unwrap(), &p), None);
	}

	#[test]
	fn a_refused_datagram_is_quoted() {
		let (src, dst) = at(V4);
		let p = datagram(src, dst, &[7; 2000]);
		let r = unreachable(&read(&p).unwrap(), &p);
		assert_eq!(r.len(), 576);
		let ip = Ipv4Packet::new_checked(&r[..]).unwrap();
		let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
		assert!(icmp.verify_checksum());
		assert_eq!((icmp.msg_type(), icmp.msg_code()), (3.into(), 3));
		assert_eq!(icmp.data()[20..28], p[20..28]);

		let (src, dst) = at(V6);
		let p = datagram(src, dst, &[7; 2000]);
		let r = unreachable(&read(&p).unwrap(), &p);
		assert!(r.len() <= IPV6_MIN_MTU);
		let ip = Ipv6Packet::new_checked(&r[..]).unwrap();
		let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
		assert!(icmp.verify_checksum(&dst.ip().to_string().parse().unwrap(), &src.ip().to_string().parse().unwrap()));
		assert_eq!((icmp.msg_type(), icmp.msg_code()), (1.into(), 4));
	}

	#[test]
	fn what_is_not_forwarded_is_dropped() {
		let (src, dst) = at(V4);
		let good = datagram(src, dst, b"x");
		assert_eq!(read(&[]), None);
		assert_eq!(read(&good[..good.len() - 1]), None);
		for many in ["224.0.0.251:5353", "255.255.255.255:67", "0.0.0.0:1"] {
			assert_eq!(read(&datagram(src, many.parse().unwrap(), b"x")), None);
		}
		assert_eq!(read(&datagram(at(V6).0, "[ff02::fb]:5353".parse().unwrap(), b"x")), None);
		let mut fragment = good.clone();
		fragment[6] |= 0x20;
		assert_eq!(read(&fragment), None);
		let mut other = good.clone();
		other[9] = 47;
		assert_eq!(read(&other), None);
		assert_eq!(read(&datagram(src, "203.0.113.7:0".parse().unwrap(), b"x")), None);
	}

	#[test]
	fn nothing_that_can_be_read_breaks_the_reader() {
		let mut n = 1u32;
		for ends in [V4, V6] {
			let (src, dst) = at(ends);
			for base in [datagram(src, dst, &[1; 40]), segment(ends, TcpControl::Syn, None, b"")] {
				for _ in 0..200_000 {
					let mut p = base.clone();
					for _ in 0..3 {
						n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
						let i = (n >> 8) as usize % p.len();
						p[i] = (n >> 24) as u8;
					}
					p.truncate(n as usize % (p.len() + 1));
					if let Some(h) = read(&p) {
						h.payload(&p);
						reset_or_unreachable(&h, &p);
					}
				}
			}
		}
	}

	fn reset_or_unreachable(h: &Head, p: &[u8]) {
		match h.kind {
			Kind::Tcp { .. } => drop(reset(h, p)),
			_ => drop(unreachable(h, p)),
		}
	}
}
