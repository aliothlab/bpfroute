// SPDX-License-Identifier: GPL-2.0-or-later
//! Resolves the address of the proxy server. Used by the VPN mode and by the module.
//!
//! `endpoint` parses the resolvers entered by the user, `lookup` selects them, `transport`
//! implements the protocols, `dial` connects, `message` encodes and decodes DNS messages, and
//! `fault` defines the errors. Results are not cached here.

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
