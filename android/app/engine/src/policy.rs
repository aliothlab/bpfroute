// SPDX-License-Identifier: GPL-2.0-or-later
//! Routes of apps, as configured by the app.

use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
	Direct,
	Proxy,
	Reject,
}

impl Route {
	/// Index in the outbounds of `hello`.
	pub fn out(self) -> u8 {
		match self {
			Route::Direct => 0,
			Route::Proxy => 1,
			Route::Reject => 254,
		}
	}

	fn of(word: &str) -> Option<Route> {
		Some(match word {
			"direct" => Route::Direct,
			"proxy" => Route::Proxy,
			"reject" => Route::Reject,
			_ => return None,
		})
	}
}

/// Addresses that are only valid on the link: link-local, multicast and broadcast.
fn on_link(ip: IpAddr) -> bool {
	match ip {
		IpAddr::V4(a) => a.is_multicast() || a.is_link_local() || a.is_broadcast(),
		IpAddr::V6(a) => a.is_multicast() || a.is_unicast_link_local(),
	}
}

/// Additional prefixes of the current network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Links(Vec<(IpAddr, u8)>);

impl Links {
	/// `address/length`, separated by spaces.
	pub fn parse(text: &str) -> Option<Links> {
		let one = |t: &str| {
			let (ip, len) = t.split_once('/')?;
			let (ip, len) = (ip.parse::<IpAddr>().ok()?, len.parse::<u8>().ok()?);
			(len <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, len))
		};
		text.split_whitespace().map(one).collect::<Option<_>>().map(Links)
	}

	/// Whether Android considers the address local: [`on_link`], RFC 1918, RFC 4193, and these
	/// prefixes.
	pub fn local(&self, ip: IpAddr) -> bool {
		on_link(ip)
			|| match ip {
				IpAddr::V4(a) => a.is_private(),
				IpAddr::V6(a) => a.is_unique_local(),
			} || self.0.iter().any(|&net| within(ip, net))
	}
}

/// The network the phone is connected to.
#[derive(Clone, Debug, Default)]
pub struct Network {
	/// Incremented when the phone changes to another network.
	pub number: u64,
	pub links: Arc<Links>,
}

fn within(ip: IpAddr, (net, len): (IpAddr, u8)) -> bool {
	match (ip, net) {
		(IpAddr::V4(a), IpAddr::V4(n)) => (a.to_bits() ^ n.to_bits()).leading_zeros() >= len as u32,
		(IpAddr::V6(a), IpAddr::V6(n)) => (a.to_bits() ^ n.to_bits()).leading_zeros() >= len as u32,
		_ => false,
	}
}

/// Why traffic was rejected although its route allows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
	/// The destination is only valid on the link, and cannot be reached through a proxy.
	Link,
	/// The destination is in the local network, for which this app would bypass the permission of
	/// the other app.
	Lan,
	/// Neither TCP nor UDP.
	Protocol,
	/// Too many connections.
	Full,
}

impl Why {
	pub fn word(self) -> &'static str {
		match self {
			Why::Link => "link",
			Why::Lan => "lan",
			Why::Protocol => "protocol",
			Why::Full => "full",
		}
	}
}

/// A route and the ID of the matching rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
	pub route: Route,
	pub rule: Option<u32>,
}

impl Verdict {
	/// Whether traffic to `dst` is allowed. The error is None if the route itself rejects it.
	pub fn admits(self, dst: IpAddr, links: &Links) -> Result<(), Option<Why>> {
		match self.route {
			Route::Reject => Err(None),
			// the server cannot reach the link of the phone
			Route::Proxy if on_link(dst) => Err(Some(Why::Link)),
			// Android requires a permission for access to the local network. Without this check,
			// apps could bypass it.
			Route::Direct if links.local(dst) => Err(Some(Why::Lan)),
			Route::Proxy | Route::Direct => Ok(()),
		}
	}
}

#[derive(Debug)]
pub struct Policy {
	pub generation: u32,
	other: Verdict,
	apps: HashMap<i32, Verdict>,
}

impl Policy {
	/// Rejects all traffic until the app has set the routes.
	pub fn closed() -> Policy {
		Policy { generation: 0, other: Verdict { route: Route::Reject, rule: None }, apps: HashMap::new() }
	}

	/// `{"gen":1,"default":["proxy",3],"apps":{"10123":["reject",1]}}`
	pub fn parse(text: &str) -> Option<Policy> {
		let v: Value = serde_json::from_str(text).ok()?;
		let verdict = |v: &Value| Some(Verdict { route: Route::of(v.get(0)?.as_str()?)?, rule: Some(v.get(1)?.as_u64()?.try_into().ok()?) });
		Some(Policy {
			generation: v.get("gen")?.as_u64()?.try_into().ok()?,
			other: verdict(v.get("default")?)?,
			apps: v.get("apps")?.as_object()?.iter().map(|(uid, v)| Some((uid.parse().ok()?, verdict(v)?))).collect::<Option<_>>()?,
		})
	}

	/// Traffic with an unknown owner is rejected, because it may belong to a blocked app.
	pub fn of(&self, uid: i32) -> Verdict {
		match uid {
			0.. => *self.apps.get(&uid).unwrap_or(&self.other),
			_ => Verdict { route: Route::Reject, rule: None },
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn apps_without_a_rule_use_the_default() {
		let p = Policy::parse(r#"{"gen":7,"default":["proxy",3],"apps":{"10123":["reject",1],"10124":["direct",2]}}"#).unwrap();
		let of = |uid| (p.of(uid).route, p.of(uid).rule);
		assert_eq!(of(10123), (Route::Reject, Some(1)));
		assert_eq!(of(10124), (Route::Direct, Some(2)));
		assert_eq!(of(0), (Route::Proxy, Some(3)));
		assert_eq!(of(-1), (Route::Reject, None));
	}

	#[test]
	fn access_to_the_local_network_is_restricted() {
		let links = Links::parse("100.64.0.0/10 2001:db8:1::/64").unwrap();
		const LINK: Result<(), Option<Why>> = Err(Some(Why::Link));
		const LAN: Result<(), Option<Why>> = Err(Some(Why::Lan));
		let admits = |route, ip: &str, links: &Links| Verdict { route, rule: None }.admits(ip.parse().unwrap(), links);
		let all = |ip: &str| [Route::Proxy, Route::Direct, Route::Reject].map(|r| admits(r, ip, &links));
		for ip in ["224.0.0.251", "239.255.255.250", "255.255.255.255", "169.254.1.1", "ff02::fb", "ff05::c", "fe80::1"] {
			assert_eq!(all(ip), [LINK, LAN, Err(None)], "{ip}");
		}
		for ip in ["10.0.0.1", "172.31.0.1", "192.168.1.1", "fd00::1"] {
			assert_eq!(all(ip), [Ok(()), LAN, Err(None)], "{ip}");
		}
		for ip in ["203.0.113.1", "172.32.0.1", "100.128.0.1", "2001:db8:2::1", "::100.64.0.1"] {
			assert_eq!(all(ip), [Ok(()), Ok(()), Err(None)], "{ip}");
		}
		// prefixes only apply to the network they belong to
		for ip in ["100.64.0.1", "100.127.255.255", "2001:db8:1::9"] {
			assert_eq!(all(ip), [Ok(()), LAN, Err(None)], "{ip}");
			assert_eq!(admits(Route::Direct, ip, &Links::default()), Ok(()), "{ip}");
		}
		for wrong in ["10.0.0.0", "10.0.0.0/33", "x/8", "2001:db8::/129"] {
			assert_eq!(Links::parse(wrong), None, "{wrong}");
		}
	}

	/// `LOCAL` in Tunnel.kt lists the prefixes excluded from the VPN by the option "Bypass LAN".
	#[test]
	fn the_local_network_matches_the_vpn() {
		let kotlin = include_str!("../../src/main/kotlin/io/github/aliothlab/approuting/vpn/Tunnel.kt");
		let (_, list) = kotlin.split_once("val LOCAL = listOf(").unwrap();
		let list: Vec<_> = list.split_once(')').unwrap().0.split('"').skip(1).step_by(2).collect();
		let links = Links::default();
		let there = Links::parse(&list.join(" ")).unwrap();
		assert_eq!(there.0.len(), list.len());
		for (net, len) in &there.0 {
			let (bits, all) = match net {
				IpAddr::V4(a) => (a.to_bits() as u128, 32),
				IpAddr::V6(a) => (a.to_bits(), 128),
			};
			let last = bits | 1u128.unbounded_shl(all - *len as u32).wrapping_sub(1);
			let edges = [bits.checked_sub(1), Some(bits), Some(last), last.checked_add(1).filter(|n| all == 128 || *n >> 32 == 0)];
			for n in edges.into_iter().flatten() {
				let ip = if all == 32 { IpAddr::V4((n as u32).into()) } else { IpAddr::V6(n.into()) };
				let inside = there.0.iter().any(|&net| within(ip, net));
				assert_eq!(links.local(ip), inside, "{ip}");
			}
		}
	}

	#[test]
	fn invalid_policies_are_rejected() {
		for text in ["", "{}", r#"{"gen":1,"default":["nowhere",3],"apps":{}}"#, r#"{"gen":1,"default":["proxy",3],"apps":{"x":["proxy",1]}}"#] {
			assert!(Policy::parse(text).is_none());
		}
		assert_eq!(Policy::closed().of(10123).route, Route::Reject);
	}
}
