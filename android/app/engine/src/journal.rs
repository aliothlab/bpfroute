// SPDX-License-Identifier: GPL-2.0-or-later
//! Information displayed by the app: connections, state of the server, and apps with connection
//! problems. The format is that of `app flows` and `app state` in android/interface.md, with an
//! additional field `why`: the reason why traffic was blocked although its route allows it.

use crate::policy::Verdict;
use resolver::Reason;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};

const MADE: usize = 4096;
const REFUSED: usize = 4096;
const NAMES: usize = 8192;
/// Number of consecutive failed connections, to more than one destination, after which an app is
/// reported.
const TROUBLES: u32 = 3;
/// Number of consecutive connections without a response after which the server is tested.
const DOUBTS: u32 = 3;
const TRY_EVERY: Duration = Duration::from_secs(60);
/// Interval at which responses of a connection are recorded.
pub const HEARD: Duration = Duration::from_secs(1);
/// A connection without a response within this time is considered failed.
pub const ANSWER: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
	Tcp,
	Udp,
	/// Protocol number.
	Other(u8),
}

impl Protocol {
	fn word(self) -> String {
		match self {
			Protocol::Tcp => "tcp".into(),
			Protocol::Udp => "udp".into(),
			Protocol::Other(1 | 58) => "icmp".into(),
			Protocol::Other(n) => format!("ip-{n}"),
		}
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
	fn word(self) -> &'static str {
		match self {
			Why::Link => "link",
			Why::Lan => "lan",
			Why::Protocol => "protocol",
			Why::Full => "full",
		}
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
	Ok,
	Unresolved(Reason),
	Unreachable,
	/// The server is in the local network and cannot be reached. The user may have to grant the
	/// permission to this app.
	Local,
	Silent,
}

impl Health {
	pub fn word(self) -> &'static str {
		match self {
			Health::Ok => "ok",
			Health::Unresolved(_) => "unresolved",
			Health::Unreachable | Health::Local => "unreachable",
			Health::Silent => "silent",
		}
	}

	/// Reason why the server could not be resolved, or `local`.
	pub fn reason(self) -> Option<String> {
		match self {
			Health::Unresolved(reason) => Some(reason.to_string()),
			Health::Local => Some("local".into()),
			_ => None,
		}
	}
}

struct Record {
	/// Unix time in seconds.
	since: u64,
	last: u64,
	/// 0 if the connection was allowed.
	refused: u32,
	protocol: Protocol,
	dst: SocketAddr,
	uid: i32,
	verdict: Verdict,
	why: Option<Why>,
	generation: u32,
	name: Option<Arc<str>>,
	ended: Option<u64>,
	/// Sequence numbers of the changes that have added and last modified it.
	added: u64,
	changed: u64,
}

struct Misses {
	since: u64,
	count: u32,
	first: IpAddr,
	several: bool,
	name: Option<Arc<str>>,
}

#[derive(Default)]
struct Inner {
	next: u64,
	change: u64,
	made: BTreeMap<u64, Record>,
	refused: BTreeMap<u64, Record>,
	/// The record that counts repeated rejections.
	repeated: HashMap<(i32, Protocol, SocketAddr), u64>,
	names: HashMap<(i32, IpAddr), Arc<str>>,
	health: Option<Health>,
	/// Consecutive connections without a response from the server.
	silent: u32,
	answered: bool,
	tried: Option<Instant>,
	misses: HashMap<i32, Misses>,
	/// Time of the last response to an app over TCP or QUIC.
	heard: HashMap<i32, Instant>,
	round: u64,
}

impl Inner {
	fn due(&mut self) -> bool {
		let doubt = !self.answered || self.silent >= DOUBTS;
		let due = doubt && self.tried.is_none_or(|t| t.elapsed() >= TRY_EVERY);
		if due {
			self.tried = Some(Instant::now());
		}
		due
	}
}

pub struct Journal {
	inner: Mutex<Inner>,
	records: watch::Sender<u64>,
	/// Incremented when the result of `state` changes.
	pub state: watch::Sender<u64>,
}

/// Record of a connection. Dropping it records the end.
pub struct Open {
	journal: Arc<Journal>,
	id: u64,
}

impl Drop for Open {
	fn drop(&mut self) {
		self.journal.end(self.id);
	}
}

fn now() -> u64 {
	SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Journal {
	pub fn new() -> Arc<Journal> {
		Arc::new(Journal { inner: Mutex::default(), records: watch::Sender::new(0), state: watch::Sender::new(0) })
	}

	fn lock(&self) -> MutexGuard<'_, Inner> {
		self.inner.lock().unwrap_or_else(|e| e.into_inner())
	}

	fn changed(&self, i: MutexGuard<'_, Inner>) {
		let change = i.change;
		drop(i);
		self.records.send_replace(change);
	}

	fn told(&self) {
		self.state.send_modify(|n| *n += 1);
	}

	/// The app with this UID has received `address` in a response for `name`.
	pub fn learn(&self, uid: i32, name: &str, addresses: &[IpAddr]) {
		let mut i = self.lock();
		if i.names.len() + addresses.len() > NAMES {
			i.names.clear();
		}
		let name: Arc<str> = name.into();
		for a in addresses {
			i.names.insert((uid, *a), name.clone());
		}
	}

	pub fn begin(self: &Arc<Self>, protocol: Protocol, uid: i32, dst: SocketAddr, verdict: Verdict, generation: u32) -> Open {
		let mut i = self.lock();
		i.next += 1;
		i.change += 1;
		let (id, change, t) = (i.next, i.change, now());
		let name = i.names.get(&(uid, dst.ip())).cloned();
		i.made.insert(
			id,
			Record { since: t, last: t, refused: 0, protocol, dst, uid, verdict, why: None, generation, name, ended: None, added: change, changed: change },
		);
		if i.made.len() > MADE {
			i.made.pop_first();
		}
		self.changed(i);
		Open { journal: self.clone(), id }
	}

	fn end(&self, id: u64) {
		let mut i = self.lock();
		i.change += 1;
		let change = i.change;
		if let Some(r) = i.made.get_mut(&id) {
			r.ended = Some(now());
			r.changed = change;
		}
		self.changed(i);
	}

	/// Rejected connections of an app to the same address and port are combined into one record.
	pub fn refuse(&self, protocol: Protocol, uid: i32, dst: SocketAddr, verdict: Verdict, why: Option<Why>, generation: u32) {
		let mut i = self.lock();
		i.change += 1;
		let (change, t) = (i.change, now());
		let key = (uid, protocol, dst);
		if let Some(id) = i.repeated.get(&key).copied()
			&& let Some(r) = i.refused.get_mut(&id)
		{
			(r.last, r.changed, r.verdict, r.why, r.generation) = (t, change, verdict, why, generation);
			r.refused = r.refused.saturating_add(1);
			return self.changed(i);
		}
		i.next += 1;
		let id = i.next;
		let name = i.names.get(&(uid, dst.ip())).cloned();
		i.refused.insert(
			id,
			Record { since: t, last: t, refused: 1, protocol, dst, uid, verdict, why, generation, name, ended: None, added: change, changed: change },
		);
		i.repeated.insert(key, id);
		if i.refused.len() > REFUSED
			&& let Some((_, old)) = i.refused.pop_first()
		{
			i.repeated.remove(&(old.uid, old.protocol, old.dst));
		}
		self.changed(i);
	}

	/// Open connections are not closed, but no longer displayed.
	pub fn clear(&self) {
		let mut i = self.lock();
		i.made.clear();
		i.refused.clear();
		i.repeated.clear();
		i.change += 1;
		i.round += 1;
		self.changed(i);
	}

	/// The server has sent authenticated data. `uid` is set for the first response to a connection
	/// of an app.
	pub fn answered(&self, uid: Option<i32>) {
		let mut i = self.lock();
		let was = i.health.replace(Health::Ok);
		let doubted = i.silent > 0 && i.misses.values().any(|m| m.count >= TROUBLES && m.several) && !i.answered;
		(i.silent, i.answered) = (0, true);
		if let Some(uid) = uid {
			i.heard.insert(uid, Instant::now());
		}
		let gone = uid.and_then(|uid| i.misses.remove(&uid)).is_some_and(|m| m.count >= TROUBLES && m.several);
		drop(i);
		if was != Some(Health::Ok) || doubted || gone {
			self.told();
		}
	}

	/// The server has accepted a connection of this app and its data, sent at `since`, but there
	/// was no response. Returns true if the server should be tested. Ignored if the app has
	/// received any response since then: browsers try QUIC and TCP at the same time.
	pub fn missed(&self, uid: i32, dst: IpAddr, since: Instant) -> bool {
		let mut i = self.lock();
		if i.heard.get(&uid).is_some_and(|t| *t + HEARD > since) {
			return false;
		}
		let name = i.names.get(&(uid, dst)).cloned();
		let m = i.misses.entry(uid).or_insert(Misses { since: now(), count: 0, first: dst, several: false, name: None });
		m.count += 1;
		m.several |= m.first != dst;
		m.name = name;
		let shown = m.count >= TROUBLES && m.several;
		i.silent += 1;
		let due = i.due();
		drop(i);
		if shown {
			self.told();
		}
		due
	}

	/// Same, for connections that do not belong to an app.
	pub fn doubt(&self) -> bool {
		let mut i = self.lock();
		i.silent += 1;
		i.due()
	}

	pub fn failed(&self, health: Health) {
		let mut i = self.lock();
		if health == Health::Silent {
			i.answered = false;
		}
		if i.health.replace(health) != Some(health) {
			drop(i);
			self.told();
		}
	}

	/// A connection to the server was established, which does not mean that it responds.
	pub fn reached(&self) {
		let mut i = self.lock();
		if matches!(i.health, Some(Health::Unreachable | Health::Local | Health::Unresolved(_))) {
			i.health = None;
			drop(i);
			self.told();
		}
	}

	/// Called when the server or the network has changed.
	pub fn forget_server(&self) {
		let mut i = self.lock();
		(i.health, i.silent, i.answered, i.tried) = (None, 0, false, None);
		i.heard.clear();
		drop(i);
		self.told();
	}

	/// Resets the state of apps whose route has changed.
	pub fn forget_troubles(&self, keep: impl Fn(i32) -> bool) {
		let mut i = self.lock();
		i.misses.retain(|&uid, _| keep(uid));
		i.heard.retain(|&uid, _| keep(uid));
		drop(i);
		self.told();
	}

	/// `{"server":"ok","reason":null,"troubles":[…]}`
	pub fn state(&self) -> String {
		let i = self.lock();
		// failures are only attributed to apps if the server responds
		let sure = i.answered && i.health == Some(Health::Ok);
		let mut troubles: Vec<_> = i.misses.iter().filter(|(_, m)| sure && m.count >= TROUBLES && m.several).collect();
		troubles.sort_by_key(|(uid, _)| **uid);
		json!({
			"server": i.health.map(Health::word),
			"reason": i.health.and_then(Health::reason),
			"troubles": troubles.iter().map(|(uid, m)| json!({"uid": uid, "since": m.since, "count": m.count, "name": m.name.as_deref()})).collect::<Vec<_>>(),
		})
		.to_string()
	}

	/// Sends all records, followed by changes, until the receiver is dropped.
	pub async fn follow(&self, to: mpsc::Sender<Vec<u8>>) {
		let mut changes = self.records.subscribe();
		let mut round = None;
		let mut seen = 0;
		loop {
			changes.mark_unchanged();
			let mut text = Vec::new();
			{
				let i = self.lock();
				let again = round.replace(i.round) != Some(i.round);
				if again {
					seen = 0;
					line(&mut text, hello());
				}
				for (id, r) in i.made.iter().filter(|(_, r)| r.changed > seen) {
					if r.added > seen {
						line(&mut text, r.line("begin", *id));
					}
					if let Some(t) = r.ended {
						line(&mut text, json!({"t": "end", "id": id, "ts": t}));
					}
				}
				for (id, r) in i.refused.iter().filter(|(_, r)| r.changed > seen) {
					line(&mut text, r.line("refused", *id));
				}
				if again {
					line(&mut text, json!({"t": "now"}));
				}
				seen = i.change;
			}
			if !text.is_empty() && to.send(text).await.is_err() {
				return;
			}
			tokio::time::sleep(Duration::from_millis(500)).await;
			tokio::select! {
				_ = changes.changed() => {}
				_ = to.closed() => return,
			}
		}
	}
}

fn line(to: &mut Vec<u8>, v: Value) {
	to.extend(v.to_string().into_bytes());
	to.push(b'\n');
}

fn hello() -> Value {
	json!({"t": "hello", "v": 1, "outs": {
		"0": {"name": "direct", "type": "direct"},
		"1": {"name": "proxy", "type": "shadowsocks"},
		"254": {"name": "reject", "type": "reject"},
	}})
}

impl Record {
	fn line(&self, t: &str, id: u64) -> Value {
		let rule = self.verdict.rule;
		let mut v = json!({
			"t": t, "id": id, "ts": self.since, "proto": self.protocol.word(),
			"dst": self.dst.ip().to_string(), "dport": self.dst.port(), "uid": self.uid, "for_uid": null, "process": null,
			"out": self.verdict.route.out(), "rule": rule, "gen": rule.map(|_| self.generation), "name": self.name.as_deref(),
		});
		if self.refused > 0 {
			v["last"] = self.last.into();
			v["count"] = self.refused.into();
			v["why"] = self.why.map(Why::word).into();
		}
		v
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::policy::Route;

	const PROXY: Verdict = Verdict { route: Route::Proxy, rule: Some(3) };
	const REJECT: Verdict = Verdict { route: Route::Reject, rule: Some(1) };

	fn at(n: u8) -> SocketAddr {
		([203, 0, 113, n], 443).into()
	}

	fn state(j: &Journal) -> Value {
		serde_json::from_str(&j.state()).unwrap()
	}

	fn read(text: Vec<u8>) -> Vec<Value> {
		String::from_utf8(text).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
	}

	/// Initial output for a new receiver.
	async fn lines(j: &Journal) -> Vec<Value> {
		let (to, mut from) = mpsc::channel(1);
		tokio::select! {
			() = j.follow(to) => unreachable!(),
			text = from.recv() => read(text.unwrap()),
		}
	}

	#[tokio::test]
	async fn existing_records_are_followed_by_new_ones() {
		let j = Journal::new();
		j.learn(10123, "example.com", &[at(1).ip()]);
		let a = j.begin(Protocol::Tcp, 10123, at(1), PROXY, 7);
		drop(j.begin(Protocol::Udp, 10124, at(1), PROXY, 7));
		let (to, mut from) = mpsc::channel(1);
		let page = async {
			let mut all = read(from.recv().await.unwrap());
			drop(a);
			all.extend(read(from.recv().await.unwrap()));
			drop(from);
			all
		};
		let ((), all) = tokio::join!(j.follow(to), page);
		let t: Vec<_> = all.iter().map(|v| v["t"].as_str().unwrap()).collect();
		assert_eq!(t, ["hello", "begin", "begin", "end", "now", "end"]);
		assert_eq!((&all[1]["name"], &all[1]["uid"], &all[1]["out"], &all[1]["gen"]), (&json!("example.com"), &json!(10123), &json!(1), &json!(7)));
		// this app has not resolved the name
		assert_eq!(all[2]["name"], Value::Null);
		assert_eq!(all[5]["id"], all[1]["id"]);
	}

	#[tokio::test]
	async fn repeated_rejections_are_counted() {
		let j = Journal::new();
		for _ in 0..3 {
			j.refuse(Protocol::Tcp, 10123, at(1), REJECT, None, 7);
		}
		j.refuse(Protocol::Tcp, 10123, at(2), REJECT, None, 7);
		j.refuse(Protocol::Udp, 10123, at(1), REJECT, None, 7);
		let counts: Vec<_> = lines(&j).await.iter().filter(|v| v["t"] == "refused").map(|v| v["count"].as_u64().unwrap()).collect();
		assert_eq!(counts, [3, 1, 1]);
	}

	#[tokio::test]
	async fn old_records_are_discarded() {
		let j = Journal::new();
		for n in 0..REFUSED as u32 + 10 {
			drop(j.begin(Protocol::Tcp, 1, (n.to_be_bytes(), 1).into(), PROXY, 1));
			j.refuse(Protocol::Tcp, 1, (n.to_be_bytes(), 1).into(), REJECT, None, 1);
		}
		let i = j.lock();
		assert_eq!((i.made.len(), i.refused.len(), i.repeated.len()), (MADE, REFUSED, REFUSED));
	}

	#[tokio::test]
	async fn cleared_records_do_not_come_back() {
		let j = Journal::new();
		let open = j.begin(Protocol::Tcp, 1, at(1), PROXY, 1);
		j.refuse(Protocol::Tcp, 1, at(1), REJECT, None, 1);
		j.clear();
		drop(open);
		assert_eq!(lines(&j).await.len(), 2);
		j.refuse(Protocol::Tcp, 1, at(1), REJECT, None, 1);
		assert_eq!(lines(&j).await[1]["count"], 1);
	}

	#[test]
	fn an_app_is_reported_if_only_its_connections_fail() {
		let j = Journal::new();
		j.answered(Some(1));
		for n in 0..5 {
			j.missed(10123, at(1).ip(), Instant::now());
			// a single destination may be down
			assert_eq!(state(&j)["troubles"], json!([]), "{n}");
		}
		j.answered(None);
		j.missed(10123, at(2).ip(), Instant::now());
		assert_eq!(state(&j)["troubles"][0]["uid"], 10123);
		assert_eq!(state(&j)["troubles"][0]["count"], 6);
		let before = Instant::now();
		j.answered(Some(10123));
		assert_eq!(state(&j)["troubles"], json!([]));
		// connections started before the last response do not count, even if they fail later
		for n in 1..=TROUBLES as u8 {
			assert!(!j.missed(10123, at(n).ip(), before));
		}
		assert_eq!(state(&j)["troubles"], json!([]));
	}

	#[test]
	fn a_suspected_server_is_tested() {
		let j = Journal::new();
		assert!(j.missed(1, at(1).ip(), Instant::now()), "the server has never responded");
		assert!(!j.missed(1, at(2).ip(), Instant::now()), "not tested again within a minute");
		j.missed(1, at(3).ip(), Instant::now());
		j.failed(Health::Silent);
		assert_eq!(state(&j), json!({"server": "silent", "reason": null, "troubles": []}));
		j.answered(None);
		assert_eq!(state(&j)["server"], "ok");
		assert_eq!(state(&j)["troubles"][0]["count"], 3, "the server responds");

		let j = Journal::new();
		j.answered(None);
		assert!(!j.missed(1, at(1).ip(), Instant::now()) && !j.missed(1, at(2).ip(), Instant::now()), "two failures are not sufficient");
		assert!(j.missed(1, at(3).ip(), Instant::now()));
	}

	#[test]
	fn a_connection_does_not_prove_that_the_server_responds() {
		let j = Journal::new();
		j.failed(Health::Unreachable);
		assert_eq!(state(&j)["server"], "unreachable");
		j.reached();
		assert_eq!(state(&j)["server"], Value::Null);
		j.failed(Health::Silent);
		j.reached();
		assert_eq!(state(&j)["server"], "silent");
		j.forget_server();
		assert_eq!(state(&j)["server"], Value::Null);
	}
}
