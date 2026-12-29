// SPDX-License-Identifier: GPL-2.0-or-later
//! Finds the addresses of the proxy server, for the VPN and for the module alike.
//!
//! `endpoint` is what the user writes, `lookup` decides who is asked and in which order,
//! `transport` has a file for each protocol, `dial` connects, `message` reads and writes DNS,
//! and `fault` says where it has failed. Nothing is kept here: that is up to the caller.

mod dial;
pub mod endpoint;
pub mod fault;
pub mod lookup;
pub mod message;
mod query;
mod transport;

pub use endpoint::{Endpoint, Kind, kind};
pub use fault::{Cause, Fault, Reason};
pub use lookup::{Found, Via, look_up};
