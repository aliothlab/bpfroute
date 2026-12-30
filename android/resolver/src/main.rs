// SPDX-License-Identifier: GPL-2.0-or-later
//! resolve [NAME ADDRESS RESOLVERS BOOTSTRAP]...: prints the addresses of each name in the format
//! of hosts(5). ADDRESS is printed first if it is still valid, but only if this network has a route
//! to it. RESOLVERS: separated by spaces, or empty for those of the network. BOOTSTRAP: resolver
//! for the host names of RESOLVERS, or empty. If a name cannot be resolved, the line "REASON NAME"
//! is printed instead, and the exit status is 1.
//!
//! resolve check RESOLVER: prints "address" or "name", depending on how RESOLVER is specified. The
//! exit status is 1 if it is invalid.
//!
//! The resolvers of a network are only known to netd, which is queried by the C library of the
//! phone, but not by a statically linked one. Therefore the module uses a separate program. It also
//! ensures that data from the network is parsed by an unprivileged process.

use resolver::lookup::ROOTS;
use resolver::{Endpoint, Found, Kind, Via, kind, look_up};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::path::Path;
use std::process::exit;
use tokio::runtime::Builder;

/// Same format as src/lib/log.c. Control characters are escaped, so that external data cannot start
/// a new line or control a terminal.
fn warn(text: &str) {
	let text: String = text.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
	eprintln!("bpfroute: names: {text}");
}

/// Does not send packets. The server may have an IPv6 address although the network has no IPv6.
fn has_route(to: IpAddr) -> bool {
	let any: IpAddr = if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
	UdpSocket::bind((any, 0)).and_then(|s| s.connect((to, 53))).is_ok()
}

fn print(name: &str, now: &str, found: Found) {
	let mut all = found.addresses;
	let now = now.parse().ok();
	let first = all.iter().position(|&a| Some(a) == now && has_route(a)).or_else(|| all.iter().position(|&a| has_route(a)));
	if let Some(i) = first {
		all[..=i].rotate_right(1);
	}
	for a in all {
		println!("{a} {name}");
	}
}

fn usage() -> ! {
	warn("usage: resolve [NAME ADDRESS RESOLVERS BOOTSTRAP]... | check RESOLVER");
	exit(2)
}

fn via(resolvers: &str, bootstrap: &str) -> Option<Via> {
	let resolvers = resolvers.split_ascii_whitespace().map(str::parse).collect::<Result<Vec<Endpoint>, _>>().ok()?;
	let bootstrap = match bootstrap {
		"" => None,
		text => Some(text.parse::<Endpoint>().ok()?.plain()?),
	};
	Some(Via { resolvers, bootstrap })
}

fn main() {
	let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.into_string().unwrap_or_else(|_| usage())).collect();
	if let [command, text] = &args[..]
		&& command == "check"
	{
		match kind(text) {
			Some(Kind::Address) => println!("address"),
			Some(Kind::Name) => println!("name"),
			None => exit(1),
		}
		return;
	}
	let (names, []) = args.as_chunks::<4>() else { usage() };
	let runtime = Builder::new_current_thread().enable_all().build().expect("failed to create the runtime");
	let mut all = true;
	for [name, now, resolvers, bootstrap] in names {
		let Some(via) = via(resolvers, bootstrap) else { usage() };
		match runtime.block_on(look_up(name, &via, Path::new(ROOTS))) {
			Ok(found) => print(name, now, found),
			Err(fault) => {
				warn(&format!("failed to resolve server {name}: {fault}"));
				println!("{} {name}", fault.reason);
				all = false;
			}
		}
	}
	// A thread may still be blocked in getaddrinfo() and hold the lock of a stream that exit()
	// would flush. All output has already been written. SAFETY: does not return
	unsafe { libc::_exit(!all as i32) }
}
