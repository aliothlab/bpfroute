// SPDX-License-Identifier: GPL-2.0-or-later
//! Where the traffic of each app goes, as the app hands it over.

use crate::journal::Why;
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
	Direct,
	Proxy,
	Reject,
}

impl Route {
	/// Its number in what `hello` lists.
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

/// To all or to one of those on the same link, and never further.
fn on_link(ip: IpAddr) -> bool {
	match ip {
		IpAddr::V4(a) => a.is_multicast() || a.is_link_local() || a.is_broadcast(),
		IpAddr::V6(a) => a.is_multicast() || a.is_unicast_link_local(),
	}
}

/// What else belongs to the network that the phone is in now, by the first bits of the address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Links(Vec<(IpAddr, u8)>);

impl Links {
	/// `address/length`, with spaces in between.
	pub fn parse(text: &str) -> Option<Links> {
		let one = |t: &str| {
			let (ip, len) = t.split_once('/')?;
			let (ip, len) = (ip.parse::<IpAddr>().ok()?, len.parse::<u8>().ok()?);
			(len <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, len))
		};
		text.split_whitespace().map(one).collect::<Option<_>>().map(Links)
	}

	/// Whether it is in the local network, as Android has it: RFC 1918 and RFC 4193 besides
	/// [`on_link`] wherever the phone is, and these.
	pub fn local(&self, ip: IpAddr) -> bool {
		on_link(ip)
			|| match ip {
				IpAddr::V4(a) => a.is_private(),
				IpAddr::V6(a) => a.is_unique_local(),
			} || self.0.iter().any(|&(net, len)| match (ip, net) {
			(IpAddr::V4(a), IpAddr::V4(n)) => (a.to_bits() ^ n.to_bits()).leading_zeros() >= len as u32,
			(IpAddr::V6(a), IpAddr::V6(n)) => (a.to_bits() ^ n.to_bits()).leading_zeros() >= len as u32,
			_ => false,
		})
	}
}

/// A route, and the number of the rule that it comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
	pub route: Route,
	pub rule: Option<u32>,
}

impl Verdict {
	/// Why it does not get through although its route would let it.
	pub fn bars(self, dst: IpAddr, links: &Links) -> Option<Why> {
		match self.route {
			Route::Reject => None,
			// no server can hand it to those next to the phone
			Route::Proxy => on_link(dst).then_some(Why::Link),
			// Android asks the user which apps may connect to the local network. This one must not do it for them.
			Route::Direct => links.local(dst).then_some(Why::Lan),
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
	/// Nothing gets through before the app has said what may.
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

	/// What belongs to nobody that is known is not let through: it could be from an app that may not connect.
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
		let bars = |route, ip: &str, links: &Links| Verdict { route, rule: None }.bars(ip.parse().unwrap(), links);
		let why = |route, ip: &str| bars(route, ip, &links);
		for ip in ["224.0.0.251", "239.255.255.250", "255.255.255.255", "169.254.1.1", "ff02::fb", "ff05::c", "fe80::1"] {
			assert_eq!([Route::Proxy, Route::Direct, Route::Reject].map(|r| why(r, ip)), [Some(Why::Link), Some(Why::Lan), None], "{ip}");
		}
		for ip in ["10.0.0.1", "172.31.0.1", "192.168.1.1", "fd00::1"] {
			assert_eq!([Route::Proxy, Route::Direct, Route::Reject].map(|r| why(r, ip)), [None, Some(Why::Lan), None], "{ip}");
		}
		for ip in ["203.0.113.1", "172.32.0.1", "100.128.0.1", "2001:db8:2::1", "::100.64.0.1"] {
			assert_eq!([Route::Proxy, Route::Direct].map(|r| why(r, ip)), [None, None], "{ip}");
		}
		// what belongs to one network does not to another
		for ip in ["100.64.0.1", "100.127.255.255", "2001:db8:1::9"] {
			assert_eq!([Route::Proxy, Route::Direct, Route::Reject].map(|r| why(r, ip)), [None, Some(Why::Lan), None], "{ip}");
			assert_eq!(bars(Route::Direct, ip, &Links::default()), None, "{ip}");
		}
		for wrong in ["10.0.0.0", "10.0.0.0/33", "x/8", "2001:db8::/129"] {
			assert_eq!(Links::parse(wrong), None, "{wrong}");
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
