// SPDX-License-Identifier: GPL-2.0-or-later
//! What is read from the interface, and the packets that are made here: refusals and UDP.

use bytes::Bytes;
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
	/// Such as a ping: what no proxy takes. The number is that of the protocol.
	Other(u8),
}

/// One that is well-formed and has one sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
	pub kind: Kind,
	pub src: SocketAddr,
	pub dst: SocketAddr,
	/// It is for several receivers, or for all. Nobody answers it: RFC 1122 3.2.2.
	pub many: bool,
	/// Where the TCP, UDP or ICMP header starts.
	at: usize,
	end: usize,
}

/// None for what is dropped: what is broken, and what the kernel itself says about the interface
/// and about what it was sent. A packet that came in parts has gone through [`Parts`] before.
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
	if src.is_unspecified() || dst.is_unspecified() || many(src) {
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
		// Only an echo request is from an app.
		IpProtocol::Icmp if body.first() != Some(&8) => return None,
		IpProtocol::Icmpv6 if body.first() != Some(&128) => return None,
		IpProtocol::Igmp | IpProtocol::Ipv6NoNxt => return None,
		other => (Kind::Other(other.into()), 0, 0),
	};
	if !matches!(kind, Kind::Other(_)) && (sport == 0 || dport == 0) {
		return None;
	}
	Some(Head { kind, src: (src, sport).into(), dst: (dst, dport).into(), many: many(dst), at, end })
}

fn many(a: IpAddr) -> bool {
	a.is_multicast() || a == IpAddr::from([255; 4])
}

/// Datagrams that are larger than the interface takes. The kernel cuts them and hands over the
/// parts in order, though those of others may come between.
#[derive(Default)]
pub struct Parts(Vec<Part>);

struct Part {
	src: IpAddr,
	dst: IpAddr,
	id: u32,
	/// Its header, without what is only there for the parts, and the data up to here.
	packet: Vec<u8>,
	header: usize,
}

/// Where a part belongs, and where its own data starts.
struct Cut {
	part: Part,
	offset: usize,
	more: bool,
	at: usize,
	end: usize,
}

impl Parts {
	/// Datagrams that are put together at the same time.
	const MOST: usize = 8;

	/// Gives back what is whole.
	pub fn join(&mut self, p: Bytes) -> Option<Bytes> {
		let Some(cut) = cut(&p) else { return Some(p) };
		let Cut { part, offset, more, at, end } = cut;
		let known = self.0.iter().position(|o| (o.src, o.dst, o.id) == (part.src, part.dst, part.id));
		let mut whole = known.map(|i| self.0.remove(i));
		if offset == 0 {
			whole = Some(part);
		}
		let mut whole = whole.filter(|w| w.packet.len() - w.header == offset)?;
		whole.packet.extend_from_slice(p.get(at..end)?);
		// the length in the header of IPv6 is without that header
		if whole.packet.len() > u16::MAX as usize + if whole.src.is_ipv4() { 0 } else { 40 } {
			return None;
		}
		if !more {
			return Some(whole.finish());
		}
		if self.0.len() == Parts::MOST {
			self.0.remove(0);
		}
		self.0.push(whole);
		None
	}
}

impl Part {
	fn finish(mut self) -> Bytes {
		let len = self.packet.len();
		if self.src.is_ipv4() {
			let mut ip = Ipv4Packet::new_unchecked(&mut self.packet);
			ip.set_total_len(len as u16);
			ip.set_more_frags(false);
			ip.set_frag_offset(0);
		} else {
			Ipv6Packet::new_unchecked(&mut self.packet).set_payload_len((len - 40) as u16);
		}
		self.packet.into()
	}
}

/// None for a packet that is whole, or broken.
fn cut(p: &[u8]) -> Option<Cut> {
	if p.first()? >> 4 == 4 {
		let ip = Ipv4Packet::new_checked(p).ok()?;
		let (offset, more, header) = (ip.frag_offset() as usize, ip.more_frags(), ip.header_len() as usize);
		if !more && offset == 0 {
			return None;
		}
		let part = Part { src: ip.src_addr().into(), dst: ip.dst_addr().into(), id: ip.ident() as u32, packet: p[..header].into(), header };
		return Some(Cut { part, offset, more, at: header, end: ip.total_len() as usize });
	}
	let ip = Ipv6Packet::new_checked(p).ok()?;
	let end = 40 + ip.payload_len() as usize;
	// where the kind of the next header is said
	let (mut says, mut at) = (6, 40);
	for _ in 0..8 {
		match IpProtocol::from(*p.get(says)?) {
			IpProtocol::HopByHop | IpProtocol::Ipv6Route | IpProtocol::Ipv6Opts => {
				says = at;
				at += (*p.get(at + 1)? as usize + 1) * 8;
			}
			IpProtocol::Ipv6Frag => {
				let part: &[u8; 8] = p[..end].get(at..at + 8)?.try_into().ok()?;
				let place = u16::from_be_bytes([part[2], part[3]]);
				let mut packet = p[..at].to_vec();
				packet[says] = part[0];
				let id = u32::from_be_bytes([part[4], part[5], part[6], part[7]]);
				let part = Part { src: ip.src_addr().into(), dst: ip.dst_addr().into(), id, packet, header: at };
				return Some(Cut { part, offset: (place & !7) as usize, more: place & 1 == 1, at: at + 8, end });
			}
			_ => return None,
		}
	}
	None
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
	let other = matches!(head.kind, Kind::Other(_));
	match (head.src.ip(), head.dst.ip()) {
		(IpAddr::V4(src), IpAddr::V4(dst)) => {
			let was = Ipv4Packet::new_unchecked(p);
			let from = was.header_len() as usize;
			let repr = Icmpv4Repr::DstUnreachable {
				reason: if other { Icmpv4DstUnreachable::CommProhibited } else { Icmpv4DstUnreachable::PortUnreachable },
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
				reason: if other { Icmpv6DstUnreachable::AdminProhibit } else { Icmpv6DstUnreachable::PortUnreachable },
				header: Ipv6Repr { src_addr: src, dst_addr: dst, next_header: was.next_header(), payload_len: head.end - 40, hop_limit: was.hop_limit() },
				data: &p[40..head.end.min(40 + QUOTE_V6)],
			};
			packet(ip(dst.into(), src.into(), IpProtocol::Icmpv6, repr.buffer_len()), |b| {
				repr.emit(&dst, &src, &mut Icmpv6Packet::new_unchecked(b), &ChecksumCapabilities::default())
			})
		}
		_ => unreachable!("source and destination have the same address family"),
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
	fn a_datagram_can_be_parsed() {
		for ends in [V4, V6] {
			let (src, dst) = at(ends);
			let p = datagram(src, dst, b"hello");
			let h = read(&p).unwrap();
			assert_eq!((h.kind, h.src, h.dst, h.payload(&p)), (Kind::Udp, src, dst, &b"hello"[..]));
		}
	}

	#[test]
	fn rst_for_a_syn_acknowledges_it() {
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
	fn rst_for_an_ack_uses_its_number() {
		let p = segment(V4, TcpControl::Psh, Some(77), b"abc");
		let r = reset(&read(&p).unwrap(), &p).unwrap();
		let t = answer(&r);
		assert!(t.rst() && !t.ack());
		assert_eq!(t.seq_number().0, 77);
	}

	#[test]
	fn no_response_to_an_rst() {
		let p = segment(V4, TcpControl::Rst, Some(1), b"");
		assert_eq!(reset(&read(&p).unwrap(), &p), None);
	}

	#[test]
	fn icmp_error_contains_the_datagram() {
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
	fn invalid_packets_and_kernel_messages_are_ignored() {
		let (src, dst) = at(V4);
		let good = datagram(src, dst, b"x");
		assert_eq!(read(&[]), None);
		assert_eq!(read(&good[..good.len() - 1]), None);
		for (from, to) in [(src, "0.0.0.0:1"), ("224.0.0.1:1".parse().unwrap(), V4.1), (src, "203.0.113.7:0")] {
			assert_eq!(read(&datagram(from, to.parse().unwrap(), b"x")), None);
		}
		// what the kernel says itself: a port that is closed, and groups that it is in
		let mut icmp = good.clone();
		(icmp[9], icmp[20]) = (1, 3);
		assert_eq!(read(&icmp), None);
		icmp[9] = 2;
		assert_eq!(read(&icmp), None);
		let mut icmp = datagram(at(V6).0, at(V6).1, b"x");
		(icmp[6], icmp[40]) = (58, 143);
		assert_eq!(read(&icmp), None);
	}

	#[test]
	fn other_protocols_are_recognized() {
		let (src, dst) = at(V4);
		let mut p = datagram(src, dst, b"x");
		(p[9], p[20]) = (1, 8);
		assert_eq!(read(&p).unwrap().kind, Kind::Other(1));
		p[9] = 47;
		let h = read(&p).unwrap();
		assert_eq!((h.kind, h.dst), (Kind::Other(47), (dst.ip(), 0).into()));
		let r = unreachable(&h, &p);
		assert_eq!((r[20], r[21]), (3, 13));
		for (from, to) in [(V4.0, "224.0.0.251:5353"), (V4.0, "255.255.255.255:67"), (V6.0, "[ff02::fb]:5353")] {
			assert!(read(&datagram(from.parse().unwrap(), to.parse().unwrap(), b"x")).unwrap().many);
		}
	}

	/// As the kernel cuts it: every part but the last one has a multiple of 8 bytes.
	fn parts(p: &[u8], size: usize, id: u8) -> Vec<Bytes> {
		let v4 = p[0] >> 4 == 4;
		let header = if v4 { 20 } else { 40 };
		let chunks: Vec<_> = p[header..].chunks(size).collect();
		chunks.iter().enumerate().map(|(i, data)| {
			let (offset, more) = (i * size, i + 1 < chunks.len());
			let mut part = p[..header].to_vec();
			if v4 {
				let mut ip = Ipv4Packet::new_unchecked(&mut part[..]);
				ip.set_total_len((header + data.len()) as u16);
				ip.set_ident(id as u16);
				ip.set_more_frags(more);
				ip.set_frag_offset(offset as u16);
			} else {
				part[6] = 44;
				part[4..6].copy_from_slice(&(8 + data.len() as u16).to_be_bytes());
				part.extend([p[6], 0]);
				part.extend((offset as u16 | more as u16).to_be_bytes());
				part.extend([0, 0, 0, id]);
			}
			part.extend_from_slice(data);
			part.into()
		}).collect()
	}

	#[test]
	fn fragments_are_reassembled() {
		for ends in [V4, V6] {
			let (src, dst) = at(ends);
			let mut all = Parts::default();
			let whole = |data: &[u8], p: Bytes| {
				let h = read(&p).unwrap();
				assert_eq!((h.kind, h.src, h.dst), (Kind::Udp, src, dst));
				assert!(h.payload(&p) == data);
			};
			let data: Vec<u8> = (0..65_000).map(|i| (i / 7) as u8).collect();
			let p = datagram(src, dst, &data);
			assert_eq!(all.join(p.clone().into()), Some(p.clone().into()));
			// two at once
			let (a, b) = (parts(&p, 8976, 1), parts(&datagram(src, dst, &data[..20_000]), 8976, 2));
			let mut done = 0;
			for i in 0..a.len() {
				for (parts, data) in [(&a, &data[..]), (&b, &data[..20_000])] {
					if let Some(p) = parts.get(i).and_then(|p| all.join(p.clone())) {
						assert_eq!(i + 1, parts.len());
						whole(data, p);
						done += 1;
					}
				}
			}
			assert_eq!((done, all.0.len()), (2, 0));
			// one without a part of it, which the next one with this number does not take over
			for p in [&a[0], &a[2], &a[3]] {
				assert_eq!(all.join(p.clone()), None);
			}
			assert_eq!(all.0.len(), 0);
			// they do not wait forever
			for id in 0..20 {
				assert_eq!(all.join(parts(&p, 8976, id)[0].clone()), None);
			}
			assert_eq!(all.0.len(), Parts::MOST);
			// the largest that there is
			let data = vec![7; if ends == V4 { 65_507 } else { 65_527 }];
			let mut largest = parts(&datagram(src, dst, &data), 8976, 9).into_iter().filter_map(|p| all.join(p));
			whole(&data, largest.next().unwrap());
			// longer than a packet can be
			for i in 0..9usize {
				let mut p = if i == 0 { a[0].to_vec() } else { a[1].to_vec() };
				if ends == V4 {
					Ipv4Packet::new_unchecked(&mut p[..]).set_frag_offset((i * 8976) as u16);
				} else {
					p[42..44].copy_from_slice(&((i * 8976) as u16 | 1).to_be_bytes());
				}
				assert_eq!(all.join(p.into()), None);
			}
			assert!(all.0.iter().all(|p| p.packet.len() < 10_000));
		}
	}

	#[test]
	fn random_input_does_not_panic() {
		let mut all = Parts::default();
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
					all.join(p.clone().into());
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
