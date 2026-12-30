// SPDX-License-Identifier: GPL-2.0-or-later
//! What `Native` in Engine.kt calls, and what it is told.

use crate::engine::{Engine, Host};
use crate::journal::Health;
use crate::policy::{Links, Policy};
use crate::server::Server;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JObject, JString, JValue};
use jni::refs::Global;
use jni::sys::{jboolean, jint, jstring};
use jni::{Env, EnvUnowned, JavaVM, jni_mangle, jni_sig, jni_str};
use resolver::{Endpoint, Kind, Via, kind};
use serde_json::{Value, json};
use std::io::Result;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc;

/// There is one for as long as the process runs.
static ENGINE: OnceLock<(Runtime, Arc<Engine>)> = OnceLock::new();

/// Two threads: the phone has better things to do with the others.
const THREADS: usize = 2;

struct App {
	vm: JavaVM,
	/// `Engine.Host`
	host: Global<JObject<'static>>,
}

impl App {
	fn call<T>(&self, f: impl FnOnce(&mut Env, &JObject) -> jni::errors::Result<T>) -> Option<T> {
		self.vm
			.attach_current_thread(|env| {
				let result = f(env, &self.host);
				if result.is_err() {
					env.exception_clear();
				}
				result
			})
			.ok()
	}
}

fn octets(ip: IpAddr) -> Vec<u8> {
	match ip {
		IpAddr::V4(ip) => ip.octets().to_vec(),
		IpAddr::V6(ip) => ip.octets().to_vec(),
	}
}

impl Host for App {
	fn owner(&self, tcp: bool, src: SocketAddr, dst: SocketAddr) -> i32 {
		self.call(|env, host| {
			let from = env.byte_array_from_slice(&octets(src.ip()))?;
			let to = env.byte_array_from_slice(&octets(dst.ip()))?;
			env.call_method(
				host,
				jni_str!("owner"),
				jni_sig!("(Z[BI[BI)I"),
				&[tcp.into(), (&from).into(), JValue::Int(src.port().into()), (&to).into(), JValue::Int(dst.port().into())],
			)?
			.i()
		})
		.unwrap_or(-1)
	}
}

fn engine() -> &'static (Runtime, Arc<Engine>) {
	ENGINE.get().expect("not initialized")
}

/// Before anything else, and only once.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn open<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>, host: JObject<'l>) {
	env.with_env(|env| -> jni::errors::Result<()> {
		let app = Arc::new(App { vm: env.get_java_vm()?, host: env.new_global_ref(host)? });
		let runtime = Builder::new_multi_thread().worker_threads(THREADS).thread_name("engine").enable_all().build().expect("failed to create the runtime");
		let engine = Engine::new(app.clone());
		let mut state = engine.journal.state.subscribe();
		runtime.spawn(async move {
			while state.changed().await.is_ok() {
				let app = app.clone();
				let tell = move || app.call(|env, host| env.call_method(host, jni_str!("changed"), jni_sig!("()V"), &[]).map(drop));
				_ = tokio::task::spawn_blocking(tell).await;
			}
		});
		assert!(ENGINE.set((runtime, engine)).is_ok(), "already initialized");
		Ok(())
	})
	.resolve::<ThrowRuntimeExAndDefault>()
}

#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn set_policy<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>, text: JString<'l>) -> jboolean {
	env.with_env(|env| -> jni::errors::Result<jboolean> {
		let policy = Policy::parse(&text.try_to_string(env)?);
		Ok(policy.map(|p| engine().1.set_policy(p)).is_some())
	})
	.resolve::<ThrowRuntimeExAndDefault>()
}

/// How a resolver is written: 0 wrongly, 1 with its address, 2 with a name, which has to be
/// resolved first. Only what the module takes as well: interface.md.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn resolver<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>, text: JString<'l>) -> jint {
	env.with_env(|env| -> jni::errors::Result<jint> {
		let text = text.try_to_string(env)?;
		let common = !text.starts_with("tcp:") && (text.contains("://") || text.parse::<IpAddr>().is_ok());
		Ok(match kind(&text).filter(|_| common) {
			None => 0,
			Some(Kind::Address) => 1,
			Some(Kind::Name) => 2,
		})
	})
	.resolve::<ThrowRuntimeExAndDefault>()
}

fn text<'l>(env: &Env<'l>, s: &JString<'l>) -> jni::errors::Result<Option<String>> {
	if s.is_null() { Ok(None) } else { s.try_to_string(env).map(Some) }
}

/// Without a resolver it is that of the network, and without a bootstrap as well.
fn via(resolver: Option<&str>, bootstrap: Option<&str>) -> Option<Via> {
	let endpoint = |text: &str| kind(text).and_then(|_| text.parse::<Endpoint>().ok());
	Some(Via {
		resolvers: match resolver {
			Some(text) => vec![endpoint(text)?],
			None => vec![],
		},
		bootstrap: match bootstrap {
			Some(text) => Some(endpoint(text)?.plain()?),
			None => None,
		},
	})
}

/// None if a part of it is wrong.
fn server<'l>(env: &Env<'l>, host: &JString<'l>, port: jint, key: &JString<'l>, dns: &JString<'l>, bootstrap: &JString<'l>) -> jni::errors::Result<Option<Server>> {
	let (host, key) = (host.try_to_string(env)?, key.try_to_string(env)?);
	let (dns, bootstrap) = (text(env, dns)?, text(env, bootstrap)?);
	Ok((|| Server::new(&host, port.try_into().ok()?, &key, via(dns.as_deref(), bootstrap.as_deref())?))())
}

/// Without a host there is none.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn set_server<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>, host: JString<'l>, port: jint, key: JString<'l>, dns: JString<'l>, bootstrap: JString<'l>) -> jboolean {
	env.with_env(|env| -> jni::errors::Result<jboolean> {
		let new = if host.is_null() { None } else { server(env, &host, port, &key, &dns, &bootstrap)? };
		let fine = host.is_null() || new.is_some();
		engine().1.set_server(new);
		Ok(fine)
	})
	.resolve::<ThrowRuntimeExAndDefault>()
}

/// Who answers behind the proxy.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn set_remote_dns<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>, address: JString<'l>) -> jboolean {
	env.with_env(|env| -> jni::errors::Result<jboolean> {
		let ip = address.try_to_string(env)?.parse();
		Ok(ip.map(|ip| engine().1.set_remote(ip)).is_ok())
	})
	.resolve::<ThrowRuntimeExAndDefault>()
}

/// One real request, and the line that `app server test` of the module has for it: interface.md.
/// May take a while.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn test<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>, host: JString<'l>, port: jint, key: JString<'l>, dns: JString<'l>, bootstrap: JString<'l>) -> jstring {
	env.with_env(|env| -> jni::errors::Result<jstring> {
		let line = match server(env, &host, port, &key, &dns, &bootstrap)? {
			Some(server) => trial_line(engine().0.block_on(server.trial(0, &engine().1.world.borrow().links.clone()))),
			None => json!({"t": "error", "code": "syntax"}),
		};
		Ok(env.new_string(line.to_string())?.into_raw())
	})
	.resolve::<ThrowRuntimeExAndDefault>()
}

fn trial_line(result: std::result::Result<u32, Health>) -> Value {
	match result {
		Ok(ms) => json!({"t": "test", "ok": true, "ms": ms}),
		Err(health) => match health.reason() {
			Some(reason) => json!({"t": "error", "code": health.word(), "reason": reason}),
			None => json!({"t": "error", "code": health.word()}),
		},
	}
}

/// Goes on with this interface, which belongs to the engine from now on.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn start<'l>(_: EnvUnowned<'l>, _: JObject<'l>, fd: jint) -> jboolean {
	// SAFETY: the app has detached it
	let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
	let (runtime, engine) = engine();
	let _inside = runtime.enter();
	engine.start(fd).is_ok()
}

#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn stop<'l>(_: EnvUnowned<'l>, _: JObject<'l>) {
	engine().1.stop();
}

/// What else is in the local network now: `address/length`, with spaces in between.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn set_links<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>, text: JString<'l>) -> jboolean {
	env.with_env(|env| -> jni::errors::Result<jboolean> {
		let links = Links::parse(&text.try_to_string(env)?);
		Ok(links.map(|l| engine().1.set_links(l)).is_some())
	})
	.resolve::<ThrowRuntimeExAndDefault>()
}

/// The phone is in another network.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn moved<'l>(_: EnvUnowned<'l>, _: JObject<'l>) {
	engine().1.network_changed();
}

#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn state<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>) -> jstring {
	env.with_env(|env| -> jni::errors::Result<jstring> { Ok(env.new_string(engine().1.journal.state())?.into_raw()) })
		.resolve::<ThrowRuntimeExAndDefault>()
}

async fn follow_into(engine: Arc<Engine>, fd: OwnedFd) -> Result<()> {
	let socket = std::os::unix::net::UnixStream::from(fd);
	socket.set_nonblocking(true)?;
	let (mut reader, mut writer) = UnixStream::from_std(socket)?.into_split();
	let (to, mut from) = mpsc::channel::<Vec<u8>>(1);
	let write = async {
		while let Some(text) = from.recv().await {
			writer.write_all(&text).await?;
		}
		Ok(())
	};
	tokio::select! {
		// the app says nothing, but it shuts its end
		_ = reader.read_u8() => Ok(()),
		() = engine.journal.follow(to) => Ok(()),
		result = write => result,
	}
}

/// Writes the connections into a socket until its other end is shut.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn follow<'l>(_: EnvUnowned<'l>, _: JObject<'l>, fd: jint) {
	// SAFETY: the app has detached it
	let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
	let (runtime, engine) = engine();
	runtime.spawn(follow_into(engine.clone(), fd));
}

#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn clear<'l>(_: EnvUnowned<'l>, _: JObject<'l>) {
	engine().1.journal.clear();
}

#[cfg(test)]
mod tests {
	use super::*;
	use resolver::{Cause, Reason};
	use std::io::Read;
	use std::time::Duration;

	struct Nobody;

	impl Host for Nobody {
		fn owner(&self, _: bool, _: SocketAddr, _: SocketAddr) -> i32 {
			-1
		}
	}

	#[tokio::test]
	async fn following_ends_with_the_reader() {
		let (mut mine, other) = std::os::unix::net::UnixStream::pair().unwrap();
		let end = mine.try_clone().unwrap();
		let task = tokio::spawn(follow_into(Engine::new(Arc::new(Nobody)), other.into()));
		let read = tokio::task::spawn_blocking(move || {
			let mut text = String::new();
			mine.read_to_string(&mut text).unwrap();
			text
		});
		tokio::time::sleep(Duration::from_millis(100)).await;
		assert!(!task.is_finished());
		end.shutdown(std::net::Shutdown::Both).unwrap();
		assert!(read.await.unwrap().ends_with("{\"t\":\"now\"}\n"));
		tokio::time::timeout(Duration::from_secs(2), task).await.unwrap().unwrap().unwrap();
	}

	#[test]
	fn user_input_is_parsed() {
		assert!(via(None, None).unwrap().resolvers.is_empty());
		let v = via(Some("https://dns.alidns.com/dns-query"), Some("223.5.5.5")).unwrap();
		assert_eq!((v.resolvers.len(), v.bootstrap), (1, Some("223.5.5.5:53".parse().unwrap())));
		for (dns, bootstrap) in [("127.0.0.1", None), ("dns.alidns.com", None), ("tls://dns.alidns.com", Some("tls://223.5.5.5")), ("tls://dns.alidns.com", Some("::1")), ("tls://dns.alidns.com", Some(""))] {
			assert!(via(Some(dns), bootstrap).is_none(), "{dns} {bootstrap:?}");
		}
	}

	#[test]
	fn test_result_has_the_format_of_the_module() {
		let silent = Reason { bootstrap: true, cause: Cause::Silent };
		assert_eq!(trial_line(Ok(86)), json!({"t": "test", "ok": true, "ms": 86}));
		assert_eq!(trial_line(Err(Health::Unresolved(silent))), json!({"t": "error", "code": "unresolved", "reason": "bootstrap.silent"}));
		assert_eq!(trial_line(Err(Health::Silent)), json!({"t": "error", "code": "silent"}));
	}
}
