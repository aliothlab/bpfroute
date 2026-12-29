// SPDX-License-Identifier: GPL-2.0-or-later
//! What `Native` in Engine.kt calls, and what it is told.

use crate::engine::{Engine, Host};
use crate::journal::Health;
use crate::policy::Policy;
use crate::server::Server;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JObject, JString, JValue};
use jni::refs::Global;
use jni::sys::{jboolean, jint, jstring};
use jni::{Env, EnvUnowned, JavaVM, jni_mangle, jni_sig, jni_str};
use resolver::Via;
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
	ENGINE.get().expect("not opened")
}

/// Before anything else, and only once.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn open<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>, host: JObject<'l>) {
	env.with_env(|env| -> jni::errors::Result<()> {
		let app = Arc::new(App { vm: env.get_java_vm()?, host: env.new_global_ref(host)? });
		let runtime = Builder::new_multi_thread().worker_threads(THREADS).thread_name("engine").enable_all().build().expect("no threads");
		let engine = Engine::new(app.clone());
		let mut state = engine.journal.state.subscribe();
		runtime.spawn(async move {
			while state.changed().await.is_ok() {
				let app = app.clone();
				let tell = move || app.call(|env, host| env.call_method(host, jni_str!("changed"), jni_sig!("()V"), &[]).map(drop));
				_ = tokio::task::spawn_blocking(tell).await;
			}
		});
		assert!(ENGINE.set((runtime, engine)).is_ok(), "opened twice");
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

/// Its words: the host, the port, the key, and who is asked for the address of the host.
fn server<'l>(env: &Env<'l>, host: &JString<'l>, port: jint, key: &JString<'l>, dns: &JString<'l>) -> jni::errors::Result<Option<Server>> {
	let resolvers = if dns.is_null() { Ok(vec![]) } else { dns.try_to_string(env)?.parse().map(|r| vec![r]) };
	let (host, key) = (host.try_to_string(env)?, key.try_to_string(env)?);
	Ok((|| Server::new(&host, port.try_into().ok()?, &key, Via { resolvers: resolvers.ok()?, bootstrap: None }))())
}

/// Without a host there is none.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn set_server<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>, host: JString<'l>, port: jint, key: JString<'l>, dns: JString<'l>) -> jboolean {
	env.with_env(|env| -> jni::errors::Result<jboolean> {
		let new = if host.is_null() { None } else { server(env, &host, port, &key, &dns)? };
		let fine = host.is_null() || new.is_some();
		engine().1.set_server(new);
		Ok(fine)
	})
	.resolve::<ThrowRuntimeExAndDefault>()
}

/// Milliseconds for one real request, or what is wrong. May take a while.
#[jni_mangle("io.github.aliothlab.approuting.vpn.Native")]
pub fn test<'l>(mut env: EnvUnowned<'l>, _: JObject<'l>, host: JString<'l>, port: jint, key: JString<'l>, dns: JString<'l>) -> jint {
	env.with_env(|env| -> jni::errors::Result<jint> {
		let Some(server) = server(env, &host, port, &key, &dns)? else { return Ok(-1) };
		Ok(match engine().0.block_on(server.trial(0)) {
			Ok(ms) => ms.min(i32::MAX as u32) as jint,
			Err(Health::Unresolved(_)) => -2,
			Err(Health::Unreachable) => -3,
			Err(_) => -4,
		})
	})
	.resolve::<ThrowRuntimeExAndDefault>()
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
	use std::io::Read;
	use std::time::Duration;

	struct Nobody;

	impl Host for Nobody {
		fn owner(&self, _: bool, _: SocketAddr, _: SocketAddr) -> i32 {
			-1
		}
	}

	#[tokio::test]
	async fn following_ends_with_its_reader() {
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
}
