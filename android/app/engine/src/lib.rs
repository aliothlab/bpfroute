// SPDX-License-Identifier: GPL-2.0-or-later
//! What forwards the traffic when the app runs as a VPN.

pub mod bridge;
pub mod dns;
pub mod engine;
pub mod journal;
pub mod lookup;
pub mod message;
pub mod packet;
pub mod policy;
pub mod server;
pub mod stream;
pub mod tcp;
pub mod udp;
