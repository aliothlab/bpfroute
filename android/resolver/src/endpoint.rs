// SPDX-License-Identifier: GPL-2.0-or-later
//! A resolver as the user writes it: `223.5.5.5`, `tcp://…`, `tls://…` or `https://…/dns-query`.

use rustls::pki_types::DnsName;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
	Address(IpAddr),
	Name(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Protocol {
	/// And TCP where UDP does not do: RFC 7766 5.
	Udp,
	Tcp,
	/// RFC 7858
	Tls,
	/// RFC 8484
	Https { path: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
	pub protocol: Protocol,
	pub host: Host,
	pub port: u16,
}

/// Whether the name of the resolver has to be resolved first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
	Address,
	Name,
}

/// What the user may choose. None if it is not written as it should be, or can only be this phone,
/// a group, or a neighbour on a link that is not named.
pub fn kind(text: &str) -> Option<Kind> {
	match text.parse::<Endpoint>().ok()?.host {
		Host::Name(_) => Some(Kind::Name),
		Host::Address(ip) => one_host(ip).then_some(Kind::Address),
	}
}

fn one_host(ip: IpAddr) -> bool {
	match ip.to_canonical() {
		IpAddr::V4(ip) => !matches!(ip.octets(), [0 | 127 | 224.., ..] | [169, 254, ..]),
		IpAddr::V6(ip) => !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_unicast_link_local()),
	}
}

fn port(text: &str) -> Option<u16> {
	// parse() takes a sign as well
	text.bytes().all(|c| c.is_ascii_digit()).then(|| text.parse().ok()).flatten().filter(|&port| port > 0)
}

/// RFC 3986 3.2, without user information: that has no place here.
fn authority(text: &str) -> Option<(Host, Option<u16>)> {
	if let Some(rest) = text.strip_prefix('[') {
		let (ip, rest) = rest.split_once(']')?;
		let host = Host::Address(ip.parse::<Ipv6Addr>().ok()?.into());
		return match rest.strip_prefix(':') {
			Some(p) => Some((host, Some(port(p)?))),
			None => rest.is_empty().then_some((host, None)),
		};
	}
	let (host, port) = match text.split_once(':') {
		Some((host, p)) => (host, Some(port(p)?)),
		None => (text, None),
	};
	let host = match host.parse::<IpAddr>() {
		Ok(ip) => Host::Address(ip),
		// what looks like a broken address is no name either
		Err(_) => Host::Name(DnsName::try_from(host).ok()?.as_ref().trim_end_matches('.').to_ascii_lowercase()),
	};
	Some((host, port))
}

fn read(text: &str) -> Option<Endpoint> {
	let Some((scheme, rest)) = text.split_once("://") else {
		let (host, port) = match text.parse::<IpAddr>() {
			Ok(ip) => (Host::Address(ip), None),
			Err(_) => authority(text)?,
		};
		// a name alone does not say how to ask it
		return matches!(host, Host::Address(_)).then_some(Endpoint { protocol: Protocol::Udp, host, port: port.unwrap_or(53) });
	};
	let (place, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
	// RFC 3986 3.1: whichever case. A keyboard of a phone may begin with a capital.
	let (protocol, usual) = match (scheme.to_ascii_lowercase().as_str(), path) {
		("tcp", "") => (Protocol::Tcp, 53),
		("tls", "") => (Protocol::Tls, 853),
		("https", path) if is_path(path) => (Protocol::Https { path: path.into() }, 443),
		_ => return None,
	};
	let (host, port) = authority(place)?;
	Some(Endpoint { protocol, host, port: port.unwrap_or(usual) })
}

/// RFC 3986 3.3 and 3.4. Where the server takes queries is up to it, so there is no usual one.
fn is_path(text: &str) -> bool {
	text.len() > 1 && text.starts_with('/') && text.bytes().all(|c| c.is_ascii_alphanumeric() || b"/?-._~!$&'()*+,;=:@%".contains(&c))
}

#[derive(Debug, PartialEq, Eq)]
pub struct Invalid;

impl FromStr for Endpoint {
	type Err = Invalid;

	fn from_str(text: &str) -> Result<Endpoint, Invalid> {
		read(text).ok_or(Invalid)
	}
}

impl fmt::Display for Host {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Host::Address(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
			Host::Address(ip) => ip.fmt(f),
			Host::Name(name) => name.fmt(f),
		}
	}
}

impl Endpoint {
	/// Where it is, if it is written as nothing but an address: what a bootstrap has to be.
	pub fn plain(&self) -> Option<SocketAddr> {
		match (&self.protocol, &self.host) {
			(Protocol::Udp, Host::Address(ip)) => Some((*ip, self.port).into()),
			_ => None,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn https(path: &str) -> Protocol {
		Protocol::Https { path: path.into() }
	}

	#[test]
	fn protocols_and_addresses_are_parsed() {
		let name = |n: &str| Host::Name(n.into());
		let ip = |a: &str| Host::Address(a.parse().unwrap());
		for (text, protocol, host, port) in [
			("223.5.5.5", Protocol::Udp, ip("223.5.5.5"), 53),
			("223.5.5.5:5353", Protocol::Udp, ip("223.5.5.5"), 5353),
			("2400:3200::1", Protocol::Udp, ip("2400:3200::1"), 53),
			("[2400:3200::1]:5353", Protocol::Udp, ip("2400:3200::1"), 5353),
			("tcp://223.5.5.5", Protocol::Tcp, ip("223.5.5.5"), 53),
			("tcp://dns.alidns.com:5353", Protocol::Tcp, name("dns.alidns.com"), 5353),
			("tls://223.5.5.5", Protocol::Tls, ip("223.5.5.5"), 853),
			("tls://dns.alidns.com", Protocol::Tls, name("dns.alidns.com"), 853),
			("tls://[2400:3200::1]:8853", Protocol::Tls, ip("2400:3200::1"), 8853),
			("https://223.5.5.5/dns-query", https("/dns-query"), ip("223.5.5.5"), 443),
			("https://dns.alidns.com/dns-query", https("/dns-query"), name("dns.alidns.com"), 443),
			("Https://Dns.AliDNS.com./dns-query", https("/dns-query"), name("dns.alidns.com"), 443),
			("https://[2606:4700::1111]:8443/a/b?x=1", https("/a/b?x=1"), ip("2606:4700::1111"), 8443),
		] {
			assert_eq!(text.parse(), Ok(Endpoint { protocol, host, port }), "{text}");
		}
	}

	#[test]
	fn invalid_addresses_are_rejected() {
		for text in [
			"", " ", " 223.5.5.5", "223.5.5.5 ", "223.5.5", "223.5.5.256", "223.5.5.5:0", "223.5.5.5:65536", "223.5.5.5:+53", "223.5.5.5:", "223.5.5.5/", "dns.alidns.com",
			"2400:3200::1:", "[223.5.5.5]", "[2400:3200::1", "[2400:3200::1]53", "fe80::1%wlan0", "://223.5.5.5", "udp://223.5.5.5", "quic://223.5.5.5", "http://223.5.5.5/dns-query",
			"tls://", "tls://223.5.5", "tls://1.1", "tls://a..b", "tls://-a.example", "tls://2400:3200::1", "tls://dns.alidns.com/", "tls://dns.alidns.com:", "tls://me@dns.alidns.com", "tls://中国.example",
			"https://dns.google", "https://dns.google/", "https:///dns-query", "https://dns.google?dns", "https://dns.google/dns-query{?dns}", "https://dns.google/dns-query#a", "https://dns.google/a b",
			"https://me:it@dns.google/dns-query", "https://dns.google:/dns-query", "https://https://dns.google/dns-query",
		] {
			assert_eq!(text.parse::<Endpoint>(), Err(Invalid), "{text}");
			assert_eq!(kind(text), None, "{text}");
		}
	}

	#[test]
	fn host_names_are_distinguished_from_addresses() {
		assert_eq!(kind("223.5.5.5"), Some(Kind::Address));
		assert_eq!(kind("https://223.5.5.5/dns-query"), Some(Kind::Address));
		assert_eq!(kind("https://dns.alidns.com/dns-query"), Some(Kind::Name));
		// of a private network, which a router may have
		assert_eq!(kind("tls://192.168.1.1"), Some(Kind::Address));
		assert_eq!(kind("fd00::1"), Some(Kind::Address));
	}

	#[test]
	fn a_bootstrap_resolver_must_be_an_address() {
		let plain = |text: &str| text.parse::<Endpoint>().unwrap().plain();
		assert_eq!(plain("223.5.5.5"), Some("223.5.5.5:53".parse().unwrap()));
		assert_eq!(plain("2400:3200::1"), Some("[2400:3200::1]:53".parse().unwrap()));
		assert_eq!(plain("tls://223.5.5.5"), None);
		assert_eq!(plain("tcp://dns.alidns.com"), None);
	}

	#[test]
	fn loopback_multicast_and_link_local_are_rejected() {
		for ip in ["0.0.0.0", "0.1.2.3", "127.0.0.1", "169.254.1.1", "224.0.0.251", "240.0.0.1", "255.255.255.255", "::", "::1", "ff02::fb", "fe80::1", "::ffff:127.0.0.1", "::ffff:224.0.0.1"] {
			assert_eq!(kind(ip), None, "{ip}");
			let host = Host::Address(ip.parse().unwrap());
			assert_eq!(kind(&format!("tls://{host}")), None, "{ip}");
			assert_eq!(kind(&format!("https://{host}/dns-query")), None, "{ip}");
		}
	}
}
