// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import io.github.aliothlab.approuting.core.*
import io.github.aliothlab.approuting.core.BackendException
import io.github.aliothlab.approuting.core.Cause
import io.github.aliothlab.approuting.core.Failure
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Reason
import io.github.aliothlab.approuting.core.Resolver
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.vpn.Place
import io.github.aliothlab.approuting.vpn.Plan
import io.github.aliothlab.approuting.vpn.Shape
import java.util.Locale
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

fun app(uid: Int, label: String, vararg packages: String, role: Role? = null, preinstalled: Boolean = false, clone: Boolean = false, installed: Long = 0, latin: String = "") = App(
	uid, label, packages.map { Member(it, if (packages.size == 1) label else it) }, preinstalled, clone, installed, role, Sound.of(latin),
)

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37])
class CoreTest {
	private val wechat = app(10_100, "微信", "com.tencent.mm", latin = "wei xin", installed = 3)
	private val clone = app(99_910_100, "微信", "com.tencent.mm", clone = true)
	private val github = app(10_101, "GitHub", "com.github.android", installed = 9)
	private val group = app(10_207, "通话服务", "com.qti.phone", "org.codeaurora.ims", role = Role.PHONE, preinstalled = true)
	private val phone = app(1001, "电话", "com.android.phone", "com.android.stk", role = Role.PHONE, preinstalled = true)
	private val core = app(1000, "Android 系统", "android", "com.android.settings", preinstalled = true)
	private val all = listOf(wechat, clone, github, group, phone, core)

	@Test
	fun `an app without a route uses the default`() {
		assertEquals(Route.PROXY, Routes().effective(wechat))
		assertEquals(Route.DIRECT, Routes(Route.DIRECT).effective(wechat))
	}

	@Test
	fun `system components can have routes`() {
		for (default in listOf(Route.PROXY, Route.DIRECT)) for (app in all) {
			assertEquals(default, Routes(default).effective(app))
			for (route in Route.entries) assertEquals(route, Routes(default).with(listOf(app), route).effective(app))
		}
	}

	@Test
	fun `users have separate routes`() {
		val r = Routes().with(listOf(clone), Route.BLOCK)
		assertEquals(mapOf("com.tencent.mm@999" to Route.BLOCK), r.apps)
		assertNull(r.own(wechat))
	}

	@Test
	fun `a route applies to all packages with the same uid`() {
		val old = Routes(apps = mapOf("com.qti.phone@0" to Route.DIRECT, "org.codeaurora.ims@0" to Route.DIRECT, "gone@0" to Route.BLOCK))
		assertEquals(Route.DIRECT, Routes(apps = mapOf("org.codeaurora.ims@0" to Route.DIRECT)).own(group))
		assertEquals(mapOf("com.qti.phone@0" to Route.PROXY, "gone@0" to Route.BLOCK), old.with(listOf(group), Route.PROXY).apps)
		assertEquals(mapOf("gone@0" to Route.BLOCK), old.with(listOf(group), null).apps)
	}

	@Test
	fun `the first matching rule applies`() {
		val r = Routes(apps = mapOf("com.qti.phone@0" to Route.PROXY, "org.codeaurora.ims@0" to Route.LAN))
		assertEquals(Route.LAN, r.own(group))
	}

	@Test
	fun `access to the local network is independent of the route`() {
		val open = Routes(lan = setOf("org.codeaurora.ims@0", "gone@0"))
		assertTrue(open.opensLan(group))
		assertEquals(setOf("org.codeaurora.ims@0", "gone@0"), open.with(listOf(group), Route.DIRECT).lan)
		assertEquals(setOf("com.qti.phone@0", "gone@0"), open.withLan(listOf(group), true).lan)
		assertEquals(setOf("gone@0"), open.withLan(listOf(group), false).lan)
		assertEquals(Routes(Route.BLOCK, mapOf("a@0" to Route.BLOCK)), Routes(Route.LAN, mapOf("a@0" to Route.LAN), setOf("a@0")).withoutLan())
	}

	@Test
	fun `blocking required system components is critical`() {
		for (route in listOf(Route.LAN, Route.BLOCK)) {
			val denied = Routes().with(all, route)
			assertEquals(listOf(group, phone, core), all.critical(Routes(), denied))
			assertEquals(emptyList<App>(), all.critical(denied, denied.with(all, Route.BLOCK)))
			assertEquals(emptyList<App>(), all.critical(denied, Routes()))
			assertEquals(emptyList<App>(), all.critical(Routes(), Routes().with(listOf(wechat, clone, github), route)))
		}
		assertEquals(emptyList<App>(), all.critical(Routes(Route.DIRECT), Routes(Route.PROXY)))
		assertEquals(emptyList<App>(), all.critical(Routes().with(all, Route.DIRECT), Routes().with(all, Route.PROXY)))
	}

	@Test
	fun `routes are written completely`() =
		assertEquals(
			"default direct\nlan-only a@0\nno-network b@999\nlan b@999\nlan c@0\nend\n",
			Routes(Route.DIRECT, mapOf("b@999" to Route.BLOCK, "a@0" to Route.LAN), setOf("c@0", "b@999")).text(),
		)

	@Test
	fun `search matches names, pinyin and packages`() {
		for (q in listOf("微", "weixin", "WX", "wei xin", "tencent")) assertEquals(q, "微信", wechat.match(q))
		assertNull(wechat.match("github"))
		assertEquals("org.codeaurora.ims", group.match("aurora"))
	}

	@Test
	fun `apps are filtered`() {
		fun shown(preinstalled: Boolean = false, disabled: Boolean = false, set: Boolean = false) =
			github.copy(preinstalled = preinstalled, disabled = disabled).let { app -> Filter.entries.filter { app.passes(it, set) } }
		assertEquals(listOf(Filter.USER, Filter.ALL), shown())
		assertEquals(listOf(Filter.SYSTEM, Filter.ALL), shown(preinstalled = true))
		assertEquals(listOf(Filter.USER, Filter.SYSTEM, Filter.ALL), shown(preinstalled = true, set = true))
		assertEquals(listOf(Filter.DISABLED, Filter.ALL), shown(disabled = true, set = true))
		assertEquals(listOf(Filter.SYSTEM, Filter.DISABLED, Filter.ALL), shown(preinstalled = true, disabled = true))
	}

	@Test
	fun `sorting`() {
		val r = Routes().with(listOf(github), Route.BLOCK)
		val some = listOf(wechat, app(1, "支付宝", "a"), app(2, "哔哩哔哩", "b"), github)
		fun names(by: Sort, reversed: Boolean = false, of: List<io.github.aliothlab.approuting.core.App> = some) = of.sorted(Order(by, reversed), r, Locale.SIMPLIFIED_CHINESE).map { it.label }
		assertEquals("GitHub", names(Sort.ROUTE, of = all).first())
		assertEquals("GitHub", names(Sort.INSTALLED, of = all).first())
		assertEquals(listOf("哔哩哔哩", "微信", "支付宝", "GitHub"), names(Sort.NAME))
		assertEquals(listOf("GitHub", "支付宝", "微信", "哔哩哔哩"), names(Sort.NAME, true))
		assertEquals("GitHub", names(Sort.ROUTE, true).last())
	}

	@Test
	fun `equal apps are sorted by name in both directions`() {
		val some = listOf("d" to 5L, "b" to 0L, "c" to 9L, "a" to 0L).mapIndexed { i, (name, at) -> app(10_300 + i, name, name).copy(installed = at) }
		val r = Routes().with(some.filter { it.label in "cb" }, Route.DIRECT).with(some.filter { it.label == "a" }, Route.PROXY)
		fun order(by: Sort, reversed: Boolean) = some.sorted(Order(by, reversed), r, Locale.ENGLISH).joinToString("") { it.label }
		assertEquals("bcad", order(Sort.ROUTE, false))
		assertEquals("dabc", order(Sort.ROUTE, true))
		assertEquals("cdab", order(Sort.INSTALLED, false))
		assertEquals("abdc", order(Sort.INSTALLED, true))
		assertEquals(listOf(true, false, true, false, false, true), Sort.entries.flatMap { listOf(Order(it), Order(it, true)) }.map { it.ascending })
	}

	@Test
	fun `server input is validated`() {
		val ok = Server(" 203.0.113.7 ", "8443", " ${FakeModule.KEY}\n")
		assertTrue(ok.complete && ok.validKey)
		assertFalse(ok.domain)
		assertEquals("host 203.0.113.7\nport 8443\nkey ${FakeModule.KEY}\nend\n", ok.trimmed().text())
		for (port in listOf("", "0", "65536", "x")) assertFalse(ok.copy(port = port).complete)
		for (key in listOf("short", FakeModule.KEY.dropLast(1), "A${FakeModule.KEY}")) assertFalse(ok.copy(key = key).validKey)
		assertTrue(Server("vps.example.com").domain)
		assertFalse(Server("2001:db8::a").domain)
	}

	@Test
	fun `links and configurations are imported`() {
		val server = Import.Ok(Server("203.0.113.7", "8443", FakeModule.KEY))
		val user = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("$METHOD:${FakeModule.KEY}".toByteArray())
		assertEquals(server, importServer(" ss://$METHOD:${FakeModule.KEY.replace("=", "%3D")}@203.0.113.7:8443#my%20server\n"))
		assertEquals(server, importServer("ss://$user@203.0.113.7:8443/?#x"))
		assertEquals(Import.Ok(Server("2001:db8::a", "1", FakeModule.KEY)), importServer("ss://$user@[2001:db8::a]:1"))
		assertEquals(server, importServer("""{"server":"203.0.113.7","server_port":8443,"password":"${FakeModule.KEY}","method":"$METHOD"}"""))
		assertEquals(server, importServer("""{"servers":[{"address":"203.0.113.7","port":8443,"password":"${FakeModule.KEY}","method":"$METHOD","plugin":null}]}"""))
		assertEquals(Import.Plugin, importServer("ss://$user@203.0.113.7:8443/?plugin=obfs"))
		assertEquals(Import.Method, importServer("ss://aes-256-gcm:x@203.0.113.7:8443"))
		for (bad in listOf("", "hello", "ss://", "ss://@@", "ss://$user@203.0.113.7", "{", "{}", "[]")) assertEquals(bad, Import.None, importServer(bad))
	}

	private fun flows(vararg lines: String) = Flows().apply { (listOf(FakeModule.HELLO) + lines).forEach(::add) }

	private fun begin(id: Int, name: String? = null, out: Int = 1, extra: String = "") =
		"""{"t":"begin","id":$id,"ts":100,"proto":"tcp","dst":"2001:db8::1","dport":443,"uid":10100,"for_uid":null,"process":null,"out":$out,"rule":6,"gen":7,"name":${name?.let { "\"$it\"" }}$extra}"""

	@Test
	fun `connections are parsed`() {
		val f = flows(begin(1, "a.example"), begin(2, out = 0), """{"t":"end","id":2,"ts":null}""", begin(3, "a.example", 0, ""","new":1"""), """{"t":"later"}""", "junk")
		assertFalse(f.ready)
		f.add(FakeModule.NOW)
		assertTrue(f.ready)
		val all = f.all()
		assertEquals(listOf(3L, 2L, 1L), all.map { it.id })
		assertEquals(listOf(Route.DIRECT, Route.DIRECT, Route.PROXY), all.map { it.route })
		assertEquals(listOf(true, false, true), all.map { it.open })
		assertEquals("[2001:db8::1]:443", all[0].endpoint)
		assertEquals(listOf("a.example" to Route.DIRECT, "2001:db8::1" to Route.DIRECT, "a.example" to Route.PROXY), all.hosts().map { it.name to it.outcome })
	}

	@Test
	fun `connections are grouped by host and outcome`() {
		val f = flows(begin(1, "a.example"), begin(2, "a.example"), begin(3, "a.example", 0), refused(4, 100, 100, 1, out = 1), refused(5, 100, 100, 7))
		val hosts = f.all().hosts().associate { (it.name to it.outcome) to it.connections.size }
		assertEquals(mapOf(("a.example" to Route.PROXY) to 2, ("a.example" to Route.DIRECT) to 1, ("192.0.2.1" to null) to 2), hosts)
	}

	private fun refused(id: Int, first: Int, last: Int, count: Int, out: Int = 2) =
		"""{"t":"refused","id":$id,"ts":$first,"last":$last,"count":$count,"proto":"udp","dst":"192.0.2.1","dport":53,"uid":10100,"for_uid":null,"process":null,"out":$out,"rule":1,"gen":7,"name":null}"""

	@Test
	fun `repeated rejections are one entry`() {
		val f = flows(begin(1), refused(2, 90, 95, 3), refused(3, 80, 100, 1, out = 1), FakeModule.NOW)
		assertEquals(listOf(1L, 3L, 2L), f.all().map { it.id })
		assertEquals(listOf(Route.PROXY, Route.PROXY, null), f.all().map { it.route })
		f.add(refused(2, 90, 101, 40))
		val c = f.all().first()
		assertEquals(listOf(2L, 90L, 101L), listOf(c.id, c.time, c.last))
		assertEquals(40, c.refused)
		assertTrue(c.dns)
		assertEquals(3, f.all().size)
		repeat(5_000) { f.add(refused(10 + it, 200, 200, 1)) }
		assertEquals(4_096 + 1, f.all().size)
		f.clear()
		assertEquals(emptyList<Connection>(), f.all())
	}

	@Test
	fun `a new hello resets the list`() {
		val f = flows(begin(1), FakeModule.NOW)
		f.add(FakeModule.HELLO)
		assertFalse(f.ready)
		assertEquals(emptyList<Connection>(), f.all())
		f.add("""{"t":"end","id":1,"ts":5}""")
	}

	@Test
	fun `the number of connections is limited`() {
		val f = flows(*Array(16_400) { begin(it) })
		assertEquals(16_384, f.all().size)
		assertEquals(16L, f.all().last().id)
	}

	private fun fails(problem: Problem, prepare: FakeModule.() -> Unit) = runBlocking {
		val got = try {
			Module(FakeModule().apply(prepare), KEY_FILE).state()
			null
		} catch (e: BackendException) {
			e.problem
		}
		assertEquals(problem, got)
	}

	@Test
	fun `every error has its own message`() {
		fails(Problem.ROOT) { exit = Module.NO_ROOT }
		fails(Problem.MISSING) { exit = 127 }
		fails(Problem.FOREIGN) { exit = 1 }
		fails(Problem.FOREIGN) { set("v" to 2) }
		for ((code, problem) in listOf("kernel" to Problem.KERNEL, "custom" to Problem.CUSTOM, "down" to Problem.DOWN, "timeout" to Problem.OTHER, "no-server" to Problem.OTHER)) {
			fails(problem) { errors["app state"] = code }
		}
	}

	@Test
	fun `the state is parsed`() = runBlocking {
		val fake = FakeModule()
		assertEquals(Status("f4eca8b", Run.OFF), Module(fake, KEY_FILE).state())
		fake.set("run" to "on", "net" to false, "server" to "silent", "key" to "missing", "no-network" to false)
		assertEquals(Status("f4eca8b", Run.ON, net = false, server = Health.SILENT, key = false, denial = Denial.REJECTED), Module(fake, KEY_FILE).states().first())
	}

	/** Result of [Module.prepare], and how often the module was installed and enabled again. */
	private fun prepared(install: Boolean = false, module: Module? = null, prepare: FakeModule.() -> Unit) = runBlocking {
		val fake = FakeModule().apply(prepare)
		val got = try {
			(module ?: Module(fake, KEY_FILE)).prepare(install)
		} catch (e: BackendException) {
			e.problem
		}
		Triple(got, fake.asked.count { it.first == "install" }, fake.asked.count { it.first == "restore" })
	}

	@Test
	fun `the module is updated with the app`() {
		val good = Status("f4eca8b", Run.OFF)
		val fails: () -> Boolean = { false }
		// same version
		assertEquals(Triple(good, 0, 0), prepared {})
		assertEquals(Triple(good, 0, 0), prepared(true) {})
		// another version, newer or older, or one that does not support this app
		assertEquals(Triple(good, 1, 0), prepared { set("version" to "old") })
		assertEquals(Triple(good, 1, 0), prepared { exit = 1 })
		// corrupt or missing files
		assertEquals(Triple(good, 1, 0), prepared { set("module" to "corrupt") })
		assertEquals(Triple(good, 1, 0), prepared { exit = 127; present = true })
		// removed by the user
		assertEquals(Triple(Problem.MISSING, 0, 0), prepared { exit = 127 })
		assertEquals(Triple(good, 1, 0), prepared(true) { exit = 127 })
		// disabled: not changed regardless of the version, unless requested by the user
		for (word in listOf("disabled", "removed")) {
			val off = good.copy(version = "old", kept = Kept.valueOf(word.uppercase()), stale = true)
			assertEquals(Triple(off, 0, 0), prepared { set("version" to "old", "module" to word) })
			assertEquals(Triple(good, 0, 1), prepared(true) { set("module" to word) })
			assertEquals(Triple(good, 1, 0), prepared(true) { set("version" to "old", "module" to word) })
		}
		// a first installation requires a reboot, and is not repeated
		val later: FakeModule.() -> Boolean = { set("module" to "restart").let { true } }
		assertEquals(Triple(Status("old", Run.ON, Kept.RESTART, true), 1, 0), prepared { set("version" to "old", "run" to "on"); installs = { later() } })
		assertEquals(Triple(Status("old", Run.ON, Kept.RESTART, true), 0, 0), prepared { set("version" to "old", "run" to "on", "module" to "restart") })
		// before the reboot it is not running and can be replaced
		assertEquals(Triple(good.copy(run = Run.DOWN, kept = Kept.RESTART), 1, 0), prepared { set("version" to "old", "run" to "down", "module" to "restart"); installs = { set("version" to packed).let { true } } })
		// without root access
		assertEquals(Triple(Problem.ROOT, 0, 0), prepared(true) { exit = Module.NO_ROOT })
		// if the update fails, the old version remains in use, and the reason is reported on request
		assertEquals(Triple(good.copy(version = "old", stale = true), 1, 0), prepared { set("version" to "old"); installs = fails })
		// KernelSU reports success although the update has failed
		assertEquals(Triple(good.copy(version = "old", stale = true), 1, 0), prepared { set("version" to "old"); installs = { true } })
		for ((code, problem) in listOf(
			"kernelsu" to Problem.KERNELSU, "late-load" to Problem.LATE_LOAD, "kernel" to Problem.KERNEL, "config" to Problem.CONFIG, "corrupt" to Problem.INSTALL, "arch" to Problem.INSTALL,
		)) {
			val says = listOf("- Running module installer", """{"t":"error","code":"$code"}""", "- Error: Failed to install module script")
			assertEquals(Triple(problem, 1, 0), prepared(true) { set("version" to "old"); installs = fails; installer = says })
			assertEquals(Triple(problem, 1, 0), prepared(true) { exit = 127; installs = fails; installer = says })
		}
	}

	@Test
	fun `a failed update is only repeated on request`() = runBlocking {
		val fake = FakeModule().apply { set("version" to "old") }
		val works = fake.installs
		fake.installs = { false }
		val module = Module(fake, KEY_FILE)
		repeat(3) { assertTrue(module.prepare().stale) }
		assertEquals(1, fake.asked.count { it.first == "install" })
		fake.installs = works
		assertFalse(module.prepare(install = true).stale)
		assertEquals(2, fake.asked.count { it.first == "install" })
	}

	@Test
	fun `concurrent installations run once and are not cancelled`() = runBlocking {
		val fake = FakeModule().apply {
			set("version" to "old")
			installed = CompletableDeferred()
		}
		val module = Module(fake, KEY_FILE)
		var began = 0
		val gone = launch { module.prepare { began++ } }
		val waits = async { module.prepare { began++ } }
		yield()
		gone.cancel()
		yield()
		assertFalse(gone.isCompleted)
		fake.installed.complete(Unit)
		assertFalse(waits.await().stale)
		assertEquals(1, began)
	}

	@Test
	fun `failing apps are part of the state`() = runBlocking {
		val fake = FakeModule()
		fake.set("run" to "on")
		assertEquals(emptyMap<Int, Trouble>(), Module(fake, KEY_FILE).state().troubles)
		fake.troubles.value = listOf(FakeModule.trouble(10_100, 5, "example.com"), FakeModule.trouble(10_101, 3, null))
		val both = mapOf(10_100 to Trouble(1_798_460_000, 5, "example.com"), 10_101 to Trouble(1_798_460_000, 3, null))
		val now = Module(fake, KEY_FILE).state()
		assertEquals(both, now.troubles)
		// The state does not change when following starts again: only the module can revoke it.
		assertEquals(listOf(both, both), Module(fake, KEY_FILE).states(now).take(2).toList().map { it?.troubles })
		fake.troubles.value = emptyList()
		assertEquals(listOf(both, emptyMap()), Module(fake, KEY_FILE).states(now).take(2).toList().map { it?.troubles })
	}

	@Test
	fun `resolvers are written and read back`() = runBlocking {
		val fake = FakeModule()
		val module = Module(fake, KEY_FILE)
		for (dns in listOf(null, Resolver("192.0.2.53"), Resolver("tls://192.0.2.53"), Resolver("https://dns.example/dns-query", "192.0.2.53"))) {
			module.setServer(Server("vps.example.com", "8443", FakeModule.KEY, dns))
			assertEquals(dns, module.server()!!.dns)
		}
		assertEquals("host vps.example.com\nport 8443\ndns https://dns.example/dns-query\ndns-resolver 192.0.2.53\nkey ${FakeModule.KEY}\nend\n", fake.asked.last { it.first == "app server set" }.second)
		module.setRemoteDns("192.0.2.54")
		assertEquals("192.0.2.54", module.options().remoteDns)
		fake.errors["app server test"] = "unresolved bootstrap.silent"
		val failed = runCatching { module.test(Server("vps.example.com", "8443", FakeModule.KEY)) }.exceptionOrNull() as BackendException
		assertEquals(Problem.UNRESOLVED to Reason(Cause.SILENT, true), failed.problem to failed.reason)
		fake.set("run" to "on", "server" to "unresolved", "reason" to "certificate-early")
		assertEquals(Reason(Cause.CERTIFICATE_EARLY, false), module.state().reason)
	}

	@Test
	fun `the home page shows the state`() {
		fun look(status: Status?, step: Step? = null, problem: Problem? = null, asked: Boolean? = null, fresh: Boolean = false) =
			home(step, status, problem, asked, Routes(), fresh).let { Triple(it.look, it.title, it.remedy) }
		val on = Status("", Run.ON)
		val off = Status("", Run.OFF)
		assertEquals(Triple(Look.OFF, R.string.setup_mode_title, null), look(null, Step.MODE))
		assertEquals(Triple(Look.WAIT, R.string.status_loading, null), look(null, Step.LOADING))
		assertEquals(Triple(Look.OFF, R.string.setup_server_title, null), look(off, Step.SERVER))
		assertEquals(Triple(Look.OFF, R.string.status_off, null), look(off))
		val blocked = Routes(apps = mapOf("a@0" to Route.BLOCK))
		assertEquals(R.string.off_rules_body, home(null, off, null, null, blocked).body)
		assertEquals(R.string.off_rules_body, home(null, off, null, null, Routes(Route.BLOCK)).body)
		assertNull(home(null, on, null, null, blocked).body)
		assertEquals(Triple(Look.OFF, R.string.setup_ready_title, null), look(off, fresh = true))
		assertEquals(R.string.setup_ready_body, home(null, off, null, null, Routes(), true).body)
		assertNull(home(null, off, null, null, blocked, true).body)
		assertEquals(Triple(Look.OFF, R.string.setup_server_title, null), look(off, Step.SERVER, fresh = true))
		assertEquals(Triple(Look.WAIT, R.string.status_connecting, null), look(off, asked = true))
		assertEquals(Triple(Look.WAIT, R.string.status_connecting, null), look(Status("", Run.STARTING)))
		assertEquals(Triple(Look.OFF, R.string.status_off, null), look(on, asked = false))
		assertEquals(Triple(Look.ON, R.string.status_on, null), look(on))
		assertEquals(Triple(Look.OFFLINE, R.string.err_network_title, null), look(on.copy(net = false, server = Health.UNREACHABLE)))
		assertEquals(Triple(Look.ERROR, R.string.err_server_title, Remedy.SERVER), look(on.copy(server = Health.UNREACHABLE)))
		assertEquals(Triple(Look.ERROR, R.string.server_err_resolve, Remedy.SERVER), look(on.copy(server = Health.UNRESOLVED)))
		val dns = Resolver("https://dns.example/dns-query", "192.0.2.53")
		fun failure(word: String?, dns: Resolver?) = home(null, on.copy(server = Health.UNRESOLVED, reason = Reason.of(word)), null, null, Routes(), dns = dns).failure
		assertEquals(Failure(R.string.server_err_resolve, R.string.dns_err_certificate_name, "https://dns.example/dns-query"), failure("certificate-name", dns))
		assertEquals(Failure(R.string.server_err_bootstrap, R.string.dns_err_no_name, "192.0.2.53"), failure("bootstrap.no-name", dns))
		assertEquals(Failure(R.string.server_err_resolve, R.string.dns_err_silent, null), failure("silent", null))
		for (word in listOf(null, "unresolved", "a word of the future")) assertNull(failure(word, dns)!!.cause)
		assertEquals(Triple(Look.ERROR, R.string.err_reply_title, Remedy.SERVER), look(on.copy(server = Health.SILENT)))
		assertEquals(Triple(Look.ERROR, R.string.err_switch_title, Remedy.RESUME), look(Status("", Run.HOLD)))
		assertEquals(Triple(Look.ERROR, R.string.err_module_title, Remedy.RESTORE), look(Status("", Run.DOWN, Kept.DISABLED)))
		// The server can be configured before the reboot.
		val down = Status("", Run.DOWN, Kept.RESTART)
		assertEquals(Triple(Look.OFF, R.string.setup_server_title, null), look(down, Step.SERVER))
		assertEquals(Triple(Look.OFF, R.string.restart_title, Remedy.RESTART), look(down))
		assertEquals(Triple(Look.OFF, R.string.restart_title, Remedy.RESTART), look(down, problem = Problem.DOWN))
		assertEquals(Triple(Look.WAIT, R.string.status_installing, null), home(null, on, null, null, Routes(), installing = true).let { Triple(it.look, it.title, it.remedy) })
		// Current problems take precedence over future ones.
		for ((status, body) in listOf(
			on.copy(kept = Kept.DISABLED, stale = true) to R.string.on_disabled_body, on.copy(kept = Kept.REMOVED) to R.string.on_removed_body,
			on.copy(stale = true) to R.string.on_stale_body, on.copy(kept = Kept.RESTART, stale = true) to R.string.on_restart_body, on.copy(kept = Kept.DISABLED, server = Health.SILENT) to R.string.err_reply_body,
		)) assertEquals(body, home(null, status, null, null, Routes()).body)
		assertEquals(Triple(Look.ERROR, R.string.err_no_module, Remedy.INSTALL), look(null, problem = Problem.MISSING))
		assertEquals(R.string.mode_err_kernelsu, home(null, null, Problem.KERNELSU, null, Routes()).body)
		assertNull(home(null, null, Problem.INSTALL, null, Routes()).body)
		assertEquals(Triple(Look.ERROR, R.string.err_vpn_title, Remedy.RECONNECT), look(Status(null, Run.REVOKED)))
		assertEquals(R.string.off_blocked_body, home(null, off.copy(guard = Guard.BLOCKING), null, null, blocked).body)
		assertEquals(R.string.private_dns_body, home(null, on, null, null, Routes(), privateDns = true).body)
		assertEquals(R.string.status_switching, home(null, on, null, null, Routes(), changing = true).title)
		assertEquals(Triple(Look.ERROR, R.string.err_config_title, Remedy.RETRY), look(Status("", Run.BAD)))
		assertEquals(Triple(Look.ERROR, R.string.err_root_title, Remedy.RETRY), look(on, problem = Problem.ROOT))
		assertEquals(Triple(Look.ERROR, R.string.err_root_title, Remedy.RETRY), look(null, Step.SERVER, Problem.ROOT))
		assertEquals(Triple(Look.ERROR, R.string.err_start_title, Remedy.RETRY), look(off, problem = Problem.KERNEL))
	}

	private val uids = mapOf("a" to 10_100, "b" to 10_101, "c" to 10_102, "c2" to 10_102, "self" to 10_999)

	/** Packages that are not visible to this app. */
	private var hidden = emptySet<String>()

	/** UIDs whose traffic is blocked by the system. */
	private val sealed = { uid: Int -> uid in 10_101..10_999 }

	private fun plan(routes: Routes, blocking: Boolean = false, sealed: (Int) -> Boolean = { false }) = Plan(routes, 7, blocking, sealed, 0) { name -> uids[name]?.let { Place(it, name !in hidden) } }

	private fun shape(routes: Routes, blocking: Boolean = false, sealed: (Int) -> Boolean = { false }) = plan(routes, blocking, sealed).shape("self" to 10_999)

	@Test
	fun `the first rule applies in the VPN`() {
		val plan = plan(Routes(apps = mapOf("a@0" to Route.DIRECT, "b@0" to Route.BLOCK, "c@0" to Route.PROXY, "c2@0" to Route.LAN, "gone@0" to Route.BLOCK, "a@10" to Route.BLOCK)))
		assertEquals(
			listOf(
				"app(a@10) -> reject", "app(b) -> reject", "app(gone) -> reject", "app(c2) -> reject", "app(a) -> direct", "app(c) -> proxy", "final -> proxy",
			),
			plan.lines.map(Line::text),
		)
		assertEquals((1..7).toList(), plan.lines.map(Line::n))
		val policy = JSONObject(plan.policy)
		assertEquals("[7,[\"proxy\",7]]", JSONArray().put(policy.getInt("gen")).put(policy.getJSONArray("default")).toString())
		val apps = policy.getJSONObject("apps")
		assertEquals(mapOf("10100" to """["direct",5]""", "10101" to """["reject",2]""", "10102" to """["reject",4]"""), apps.keys().asSequence().associateWith { key -> "${apps.getJSONArray(key)}" })
	}

	@Test
	fun `direct apps are excluded from the VPN unless that is blocked`() {
		val some = Routes(apps = mapOf("a@0" to Route.DIRECT, "b@0" to Route.BLOCK, "c@0" to Route.DIRECT))
		assertEquals(Shape(except = mapOf("a" to 10_100, "c" to 10_102, "self" to 10_999)), shape(some))
		assertEquals(Shape(except = mapOf("self" to 10_999)), shape(some, true))
		assertEquals(Shape(except = mapOf("self" to 10_999)), shape(Routes()))
		assertEquals(Shape(only = mapOf("b" to 10_101)), shape(some.copy(default = Route.DIRECT)))
		assertEquals(Shape(except = mapOf("self" to 10_999)), shape(some.copy(default = Route.DIRECT), true))
		// an empty list would include all apps, so all are included, and the engine connects directly on their behalf,
		// except to the local network
		assertEquals(Shape(except = mapOf("self" to 10_999), lan = false), shape(Routes(Route.DIRECT)))
		assertEquals(Shape(except = mapOf("self" to 10_999), lan = false), shape(Routes(Route.DIRECT, mapOf("self@0" to Route.PROXY))))
		assertEquals(Shape(except = mapOf("self" to 10_999)), shape(Routes(Route.DIRECT), true))
	}

	@Test
	fun `blocked apps are excluded from the VPN if the system blocks all of their traffic`() {
		val some = Routes(apps = mapOf("a@0" to Route.DIRECT, "b@0" to Route.BLOCK, "c@0" to Route.BLOCK, "c2@0" to Route.PROXY))
		val self = Shape(except = mapOf("self" to 10_999))
		for (default in listOf(Route.PROXY, Route.DIRECT)) {
			assertEquals(Shape(except = mapOf("b" to 10_101, "c" to 10_102, "self" to 10_999)), shape(some.copy(default = default), blocking = true, sealed = sealed))
			assertEquals(self, shape(some.copy(default = default), blocking = true))
		}
		// the system does not block all of its traffic
		assertEquals(self, shape(Routes(apps = mapOf("a@0" to Route.BLOCK)), blocking = true, sealed = sealed))
		// not available in this mode
		assertEquals(Shape(except = mapOf("b" to 10_101, "self" to 10_999)), shape(Routes(apps = mapOf("b@0" to Route.LAN)), blocking = true, sealed = sealed))
		// apps that are not visible remain included
		hidden = setOf("b")
		assertEquals(Shape(except = mapOf("c" to 10_102, "self" to 10_999)), shape(some, blocking = true, sealed = sealed))
		// always rejected by the engine, as an app is included before the engine receives the new policy
		assertEquals("""["reject",1]""", "${JSONObject(plan(some, blocking = true, sealed = sealed).policy).getJSONObject("apps")["10101"]}")
		assertEquals(self, shape(Routes(apps = mapOf("self@0" to Route.BLOCK)), blocking = true, sealed = sealed))
	}

	@Test
	fun `all other apps can be blocked`() {
		val self = Shape(except = mapOf("self" to 10_999))
		for (default in listOf(Route.LAN, Route.BLOCK)) {
			val some = Routes(default, mapOf("a@0" to Route.DIRECT, "b@0" to Route.PROXY, "c@0" to Route.BLOCK))
			assertEquals("final -> reject", plan(some).lines.last().text)
			assertEquals("""["reject",4]""", "${JSONObject(plan(some).policy).getJSONArray("default")}")
			// includes everything that uses the default, as the system does not block root
			assertEquals(Shape(except = mapOf("a" to 10_100, "self" to 10_999)), shape(some))
			assertEquals(self, shape(some, blocking = true))
			assertEquals(Shape(except = mapOf("c" to 10_102, "self" to 10_999)), shape(some, blocking = true, sealed = sealed))
		}
	}

	@Test
	fun `routes apply to apps that are not visible`() {
		val some = Routes(apps = mapOf("a@0" to Route.DIRECT, "b@0" to Route.BLOCK, "c@0" to Route.DIRECT, "c2@0" to Route.DIRECT))
		val all = Shape(except = mapOf("self" to 10_999))
		hidden = setOf("a", "b", "c")
		// The engine identifies apps by UID.
		assertEquals("""{"10100":["direct",2],"10101":["reject",1],"10102":["direct",3]}""", JSONObject(plan(some).policy).getJSONObject("apps").run { keys().asSequence().sorted().joinToString(",", "{", "}") { "\"$it\":${get(it)}" } })
		// The first one remains in the VPN, and the engine connects on its behalf. The second one can be excluded
		// through a visible package.
		assertEquals(Shape(except = mapOf("c2" to 10_102, "self" to 10_999)), shape(some))
		// b cannot be the only app included. If it were excluded, it would not be rejected.
		assertEquals(all, shape(some.copy(default = Route.DIRECT)))
		hidden = setOf("a")
		assertEquals(Shape(only = mapOf("b" to 10_101)), shape(some.copy(default = Route.DIRECT)))
		assertEquals(all, shape(some, true))
	}

	@Test
	fun `routes are read back`() {
		val routes = Routes(Route.DIRECT, mapOf("a@0" to Route.LAN, "b@0" to Route.BLOCK, "c@0" to Route.PROXY), setOf("c@0", "e@0"))
		assertEquals(routes, Routes.read(routes.text()))
		assertEquals(Routes(), Routes.read(""))
	}

	@Test
	fun `routes of version 0_1 are converted`() = runBlocking {
		val routes = Routes(apps = mapOf("a@0" to Route.BLOCK, "b@0" to Route.BLOCK))
		assertEquals(routes, Routes.read("default proxy\nblock a@0\nno-network b@0\nend\n"))
		val fake = FakeModule().apply { this.routes += mapOf("a@0" to "block", "b@0" to "no-network") }
		assertEquals(routes, Module(fake, KEY_FILE).routes())
	}
}
