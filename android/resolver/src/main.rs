// SPDX-License-Identifier: GPL-2.0-or-later
//! resolve [NAME ADDRESS RESOLVERS BOOTSTRAP]...: the addresses of each name, a line each as
//! hosts(5) has it, and first the one to go to: ADDRESS if it is still among them, but only one
//! that this network has a way to. RESOLVERS: whom to ask, with spaces between them, or empty for
//! those of the network. BOOTSTRAP: whom to ask where those are that have a name, likewise. For a
//! name that was not found there is a line "REASON NAME" instead, and it ends with 1.
//!
//! resolve check RESOLVER: "address" or "name", for how RESOLVER says where it is, or it ends
//! with 1 if that cannot be one.
//!
//! Which resolvers a network has is known to netd alone. The C library of the phone asks it, one
//! that is linked in does not. So this is a program of its own, for the module. What comes from
//! outside is read here, by a process that may do nothing and is gone when it has the answer.

use resolver::lookup::ROOTS;
use resolver::{Endpoint, Found, Kind, Via, kind, look_up};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::path::Path;
use std::process::exit;
use tokio::runtime::Builder;

/// As src/lib/log.c has it. Nothing that came from outside can begin a line or steer a terminal.
fn warn(text: &str) {
	let text: String = text.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
	eprintln!("bpfroute: names: {text}");
}

/// Nothing is sent. A server may have an address of IPv6 and the network not.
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
	// A thread may still wait in getaddrinfo(), and hold the lock of a stream that exit() of the C
	// library wants to flush. Nothing is left to be written here: each line went out at its end.
	// SAFETY: it does not return
	unsafe { libc::_exit(!all as i32) }
}
