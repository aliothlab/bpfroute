// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.net.InetAddresses
import android.net.IpPrefix
import android.net.Uri
import android.os.Looper
import android.os.Process
import android.provider.Settings
import io.github.aliothlab.approuting.core.BackendException
import io.github.aliothlab.approuting.core.Guard
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Kind
import io.github.aliothlab.approuting.core.Look
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Role
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Routes
import io.github.aliothlab.approuting.core.Run
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.data.Packages
import io.github.aliothlab.approuting.data.Store
import io.github.aliothlab.approuting.data.Su
import io.github.aliothlab.approuting.vpn.Known
import io.github.aliothlab.approuting.vpn.Place
import io.github.aliothlab.approuting.vpn.Removals
import io.github.aliothlab.approuting.vpn.Tunnel
import io.github.aliothlab.approuting.vpn.Way
import io.github.aliothlab.approuting.vpn.isGrapheneOs
import io.github.aliothlab.approuting.vpn.links
import io.github.aliothlab.approuting.vpn.privileged
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.concurrent.thread
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowVpnService

/** Classes that use system APIs. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37], application = TestApp::class, qualifiers = "zh-rCN")
class DataTest {
	@get:Rule
	val folder = TemporaryFolder()

	/** Runs commands without su. [adb] replaces /data/adb. */
	private fun su(adb: File, module: () -> InputStream = { zip("v1") }) = Su(module, folder.root, listOf("sh", "-c"), adb.path)

	private fun File.script(text: String) {
		parentFile!!.mkdirs()
		writeText("#!/bin/sh\n$text\n")
		setExecutable(true)
	}

	/** Runs [script] instead of the program of the module. */
	private fun su(script: String) = folder.newFolder().let {
		File(it, "modules/bpfroute/bin/bpfroute").script(script)
		su(it)
	}

	private fun zip(version: String) = ByteArrayOutputStream().also {
		ZipOutputStream(it).use { zip ->
			for ((name, text) in listOf("customize.sh" to "x", "module.prop" to "id=bpfroute\nversion=$version\nversionCode=7\n")) {
				zip.putNextEntry(ZipEntry(name))
				zip.write(text.toByteArray())
			}
		}
	}.toByteArray().inputStream()

	private fun problem(su: Su) = runBlocking {
		try {
			Module(su, KEY_FILE).state()
			null
		} catch (e: BackendException) {
			e.problem
		}
	}

	@Test
	fun `results of su`() {
		assertEquals(Problem.ROOT, problem(NO_SU))
		assertEquals(Problem.MISSING, problem(su(folder.newFolder())))
		assertEquals(Problem.FOREIGN, problem(su("echo 'unknown command: app' >&2; exit 1")))
		assertEquals(Problem.KERNEL, problem(su("""echo '{"t":"error","code":"kernel","message":"x"}'; exit 1""")))
		assertNull(problem(su("""echo '{"t":"state","v":1,"version":"x","run":"on","net":true}'""")))
	}

	@Test
	fun `data is passed on standard input`() = runBlocking {
		val seen = folder.newFile()
		val server = Server("203.0.113.7", "8443", FakeModule.KEY)
		Module(su("echo \"$*\" > $seen; cat >> $seen"), KEY_FILE).setServer(server)
		assertEquals("app server set\n${server.text()}", seen.readText())
	}

	@Test
	fun `unread input is not an error`() {
		runBlocking { Module(su("exit 0"), KEY_FILE).setServer(Server("x".repeat(200_000), "1", FakeModule.KEY)) }
	}

	@Test
	fun `following ends with the collector or the command`() = runBlocking {
		val ended = File(folder.root, "ended")
		val module = Module(su("""echo '{"t":"state","v":1,"version":"x","run":"on","net":true}'; cat > /dev/null; touch $ended"""), KEY_FILE)
		assertEquals(Run.ON, module.states().first()?.run)
		for (i in 0..<50) if (!ended.exists()) Thread.sleep(100)
		assertTrue(ended.exists())
		assertEquals(listOf("1", "2"), su("echo 1; echo 2").follow("x").toList())
		assertEquals(emptyList<String>(), NO_SU.follow("x").toList())
	}

	@Test
	fun `the version is read from the package`() = runBlocking {
		assertEquals("0.1.0-7-gabc", su(folder.root) { zip("0.1.0-7-gabc") }.packed())
	}

	@Test
	fun `KernelSU installs the module, a failure leaves no files`() = runBlocking {
		val adb = folder.newFolder()
		val file = File(folder.root, "module.zip")
		val half = File(adb, "modules_update/bpfroute")
		fun ksud(script: String) = File(adb, "ksud").script("echo \"$*\" >> $adb/asked; $script")

		// KernelSU is not installed
		assertEquals(127, su(adb).install().second)
		ksud("cmp $file $adb/packed && echo '- Done'; echo 'to the log' >&2")
		File(adb, "packed").writeBytes(zip("v1").readBytes())
		assertEquals(listOf("- Done", "to the log") to 0, su(adb).install())
		assertEquals("module install $file\n", File(adb, "asked").readText())
		assertFalse(file.exists())
		ksud("mkdir -p $half; echo '- Error'; exit 1")
		assertEquals(listOf("- Error") to 1, su(adb).install())
		assertFalse(half.exists() || file.exists())
		// no space left
		assertEquals(1, su(adb) { throw IOException() }.install().second)
		assertFalse(file.exists())
		assertEquals(Module.NO_ROOT, Su({ zip("v1") }, folder.root, listOf("/nonexistent/su", "-c")).install().second)
	}

	@Test
	fun `installations are exclusive and survive the app`() {
		val adb = folder.newFolder()
		File(adb, "ksud").script("echo begin >> $adb/log; echo said; sleep 1; echo said || exit 1; echo end >> $adb/log")
		val first = thread { runBlocking { withTimeoutOrNull(300) { su(adb).install() } } }
		first.join()
		runBlocking { assertEquals(0, su(adb).install().second) }
		assertEquals(listOf("begin", "end", "begin", "end"), File(adb, "log").readLines())
	}

	@Test
	fun `the module is enabled again in KernelSU`() = runBlocking {
		val adb = folder.newFolder()
		File(adb, "ksud").script("echo \"$*\" >> $adb/asked")
		assertFalse(su(adb).present())
		File(adb, "modules/bpfroute").mkdirs()
		assertTrue(su(adb).present())
		assertEquals(0, su(adb).restore())
		assertEquals(listOf("module undo-uninstall bpfroute", "module enable bpfroute"), File(adb, "asked").readLines())
	}

	private fun install(name: String, uid: Int, label: String, online: Boolean = true, system: Boolean = false, updated: Boolean = false, icon: Boolean = false, permissions: Int = 0, enabled: Boolean = true) {
		val pm = shadowOf(RuntimeEnvironment.getApplication().packageManager)
		pm.installPackage(PackageInfo().apply {
			packageName = name
			firstInstallTime = 5
			requestedPermissions = (listOfNotNull(Manifest.permission.INTERNET.takeIf { online }) + List(permissions) { "p$it" }).toTypedArray()
			requestedPermissionsFlags = IntArray(requestedPermissions!!.size) { PackageInfo.REQUESTED_PERMISSION_GRANTED }
			applicationInfo = ApplicationInfo().apply {
				packageName = name
				this.uid = uid
				nonLocalizedLabel = label
				this.enabled = enabled
				flags = (if (system) ApplicationInfo.FLAG_SYSTEM else 0) or if (updated) ApplicationInfo.FLAG_UPDATED_SYSTEM_APP else 0
			}
		})
		if (icon) ComponentName(name, "Main").let {
			pm.addActivityIfNotPresent(it)
			pm.addIntentFilterForActivity(it, IntentFilter(Intent.ACTION_MAIN).apply { addCategory(Intent.CATEGORY_LAUNCHER) })
		}
	}

	@Test
	fun `GrapheneOS is identified by an app signed with the key of the system`() {
		val packages = RuntimeEnvironment.getApplication().packageManager
		@Suppress("DEPRECATION")
		fun sign(name: String, key: String) = shadowOf(packages).installPackage(PackageInfo().apply {
			packageName = name
			signatures = arrayOf(Signature(key.toByteArray()))
		})
		sign("android", "system")
		assertFalse(packages.isGrapheneOs)
		sign("app.grapheneos.networklocation", "other")
		assertFalse(packages.isGrapheneOs)
		sign("app.grapheneos.networklocation", "system")
		assertTrue(packages.isGrapheneOs)
	}

	@Test
	fun `apps that may bypass a VPN are identified like in the system`() {
		val context = RuntimeEnvironment.getApplication()
		val packages = shadowOf(context.packageManager)
		fun install(name: String, uid: Int, system: Boolean = false, target: Int = 37, permission: String? = null, granted: Boolean = true) =
			packages.installPackage(PackageInfo().apply {
				packageName = name
				applicationInfo = ApplicationInfo().apply {
					packageName = name
					this.uid = uid
					flags = if (system) ApplicationInfo.FLAG_SYSTEM else 0
					targetSdkVersion = target
				}
				if (permission != null) {
					requestedPermissions = arrayOf(permission)
					requestedPermissionsFlags = intArrayOf(if (granted) PackageInfo.REQUESTED_PERMISSION_GRANTED else 0)
				}
			})
		install("shell", 2_000, system = true)
		install("app", 10_100)
		install("old", 10_101, target = 28)
		install("preinstalled", 10_102, system = true)
		install("old.preinstalled", 10_103, system = true, target = 28)
		install("restricted", 10_104, system = true, permission = "android.permission.CONNECTIVITY_USE_RESTRICTED_NETWORKS")
		install("denied", 10_105, permission = "android.permission.NETWORK_STACK", granted = false)
		install("listed", 10_106)
		Settings.Global.putString(context.contentResolver, "uids_allowed_on_restricted_networks", "10106;10107")
		assertEquals(setOf(2_000, 10_103, 10_104, 10_106, 10_107), privileged(context) - Process.myUid())
	}

	private fun service(name: String, action: String) = ComponentName(name, "Service").let {
		val pm = shadowOf(RuntimeEnvironment.getApplication().packageManager)
		pm.addServiceIfNotPresent(it)
		pm.addIntentFilterForService(it, IntentFilter(action))
	}

	@Test
	fun `one row per uid with network access`() {
		install("com.tencent.mm", 10_100, "微信", icon = true)
		install("offline", 10_101, "计算器", online = false, icon = true)
		install("com.android.mtp", 10_112, "MTP 主机", system = true)
		install("com.android.providers.downloads", 10_112, "下载管理器", system = true, permissions = 9)
		install("com.miui.weather", 10_113, "天气", system = true, icon = true)
		install("com.miui.updated", 10_114, "更新过", system = true, updated = true)
		install("com.qti.phone", 10_207, "qti", system = true)
		install("org.codeaurora.ims", 10_207, "ims", system = true)
		service("org.codeaurora.ims", "android.telephony.ims.ImsService")
		install("vendor.qti.iwlan", 10_143, "iwlan", system = true)
		install("com.qualcomm.qti.cne", 10_143, "cne", system = true)
		service("vendor.qti.iwlan", "android.telephony.data.DataService")
		install("com.android.phone", 1_001, "电话", system = true)
		install("off", 10_120, "已关", system = true, enabled = false)
		install("half.off", 10_121, "关了一半", permissions = 9, enabled = false)
		install("half.on", 10_121, "还开着")
		install("com.android.settings", 1_000, "设置", system = true, icon = true)
		install("com.android.keychain", 1_000, "密钥链", system = true)
		val all = Packages(RuntimeEnvironment.getApplication()).load(emptyList()).associateBy { it.uid }

		assertFalse(10_101 in all)
		assertEquals(listOf("微信", "weixin", "wx"), all.getValue(10_100).let { listOf(it.label, it.sound.full, it.sound.initials) })
		assertFalse(all.getValue(10_100).preinstalled)
		assertEquals("下载管理器", all.getValue(10_112).label)
		assertTrue(all.getValue(10_112).preinstalled)
		assertFalse(all.getValue(10_113).preinstalled)
		assertTrue(all.getValue(10_114).preinstalled)
		assertEquals(listOf(5L, 0L, 0L), listOf(10_100, 10_113, 10_114).map { all.getValue(it).installed })
		assertEquals("通话服务" to Role.PHONE, all.getValue(10_207).let { it.label to it.role })
		assertEquals("移动网络服务" to Role.NETWORK, all.getValue(10_143).let { it.label to it.role })
		assertEquals("电话" to Role.PHONE, all.getValue(1_001).let { it.label to it.role })
		assertEquals(setOf(10_120), all.values.filter { it.disabled }.mapTo(HashSet()) { it.uid })
		assertEquals("还开着", all.getValue(10_121).label)
		assertEquals("Android 系统", all.getValue(1_000).label)
		assertEquals("com.android.settings", all.getValue(1_000).members.first().packageName)
		assertTrue(all.getValue(1_000).preinstalled && all.getValue(1_000).core)
	}

	@Test
	fun `the list contains apps that are not visible`() {
		install("com.tencent.mm", 10_100, "微信", icon = true)
		install("offline", 10_101, "计算器", online = false, icon = true)
		val context = RuntimeEnvironment.getApplication()
		val packages = Packages(context)
		val all = packages.load(listOf(
			Installed("com.tencent.mm", 10_100, "/data/app/mm/base.apk"), Installed("me.weishu.kernelsu", 10_359, "/data/app/gone/base.apk"),
			Installed("gone.meanwhile", 10_360, null), Installed("hidden.member", 10_100, null),
		)).associateBy { it.uid }
		assertEquals(setOf(10_100, 10_359, 10_360), all.keys)
		val hidden = all.getValue(10_359)
		assertEquals(listOf("me.weishu.kernelsu", "me.weishu.kernelsu@0", false, null), listOf(hidden.label, hidden.keys.single(), hidden.preinstalled, hidden.installed))
		assertEquals("gone.meanwhile", all.getValue(10_360).label)
		assertEquals(listOf("com.tencent.mm", "hidden.member"), all.getValue(10_100).members.map { it.packageName })
		assertEquals(5L, all.getValue(10_100).installed)
		packages.icon(hidden)
	}

	@Test
	fun `local prefixes of the network`() {
		fun ip(text: String) = InetAddresses.parseNumericAddress(text)
		fun net(text: String) = IpPrefix(ip(text.substringBefore('/')), text.substringAfter('/').toInt())
		val own = mapOf(ip("198.51.100.7") to 24, ip("2001:db8:1::7") to 64)
		val ways = listOf(Way(net("0.0.0.0/0"), true), Way(net("::/0"), true), Way(net("2001:db8:2::/64"), false), Way(net("2001:db8:3::/64"), true), Way(net("2001:db8::/46"), true))
		assertEquals(setOf("198.51.100.0/24", "2001:db8:1::/64", "2001:db8:2::/64", "2001:db8::/46", "100.64.0.0/10").map(::net).toSet(), links(own, ways, cellular = false))
		assertEquals(emptySet<IpPrefix>(), links(own, ways, cellular = true))
		// A default route does not define local addresses, even without a gateway.
		assertEquals(setOf(net("100.64.0.0/10")), links(emptyMap(), listOf(Way(net("::/0"), false)), cellular = false))
	}

	@Test
	fun `apps are remembered when they become invisible`() {
		val context = RuntimeEnvironment.getApplication()
		val prefs = context.getSharedPreferences("known", Context.MODE_PRIVATE)
		fun known() = Known(context.packageManager, prefs, 0)
		val code = folder.newFile("base.apk").path
		install("seen", 10_100, "微信", icon = true)
		// The module provides all apps, including those of other users.
		known().learn(listOf(Installed("seen", 10_100, "/x"), Installed("telegram", 10_338, code), Installed("moved", 10_339, "/data/app/gone/base.apk"), Installed("telegram2", 1_010_338, code)))
		assertEquals(Place(10_100), known().find("seen"))
		assertEquals(Place(10_338, seen = false), known().find("telegram"))
		assertEquals(Place(10_339, seen = false), known().find("moved"))
		assertNull(known().find("telegram2"))
		assertNull(known().find("never.there"))
		// Only visible apps are included.
		assertEquals(mapOf("seen" to 10_100, "telegram" to 10_338), known().all().filter { it.packageName != context.packageName }.associate { it.packageName to it.uid })
		// Visible apps are saved automatically.
		shadowOf(context.packageManager).removePackage("seen")
		assertEquals(Place(10_100, seen = false), known().find("seen"))
		// The UID now belongs to another app.
		install("other", 10_100, "淘宝", icon = true)
		assertNull(known().find("seen"))
		assertEquals(Place(10_100), known().find("other"))
		// A new installation has another UID, and an uninstalled app has none.
		known().moved("telegram", 10_400)
		assertEquals(Place(10_400, seen = false), known().find("telegram"))
		known().moved("telegram", null)
		assertNull(known().find("telegram"))
		// The next list of the module replaces all entries.
		known().learn(emptyList())
		assertNull(known().find("moved"))
		assertEquals(Place(10_100), known().find("other"))
	}

	@Test
	fun `apps uninstalled while the VPN is off are removed`() = runBlocking {
		val context = RuntimeEnvironment.getApplication()
		val prefs = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)
		install("browser", 10_100, "浏览器", icon = true)
		context.app.vpn.setRoutes(Routes(Route.DIRECT, mapOf("browser@0" to Route.PROXY)))
		fun known() = Known(context.packageManager, prefs, 0)
		context.app.vpn.rules()
		shadowOf(context.packageManager).removePackage("browser")
		assertEquals(Place(10_100, seen = false), known().find("browser"))
		// The broadcast starts the app.
		val gone = Intent(Intent.ACTION_PACKAGE_FULLY_REMOVED, Uri.parse("package:browser"))
		assertEquals(listOf(Removals::class.java.name), context.packageManager.queryBroadcastReceivers(gone, PackageManager.ResolveInfoFlags.of(0)).map { it.activityInfo.name })
		context.app.vpn.moved("browser", 10_100, added = false)
		shadowOf(Looper.getMainLooper()).idle()
		assertNull(known().find("browser"))
		assertEquals(setOf(10_100), context.app.vpn.state().removed)
	}

	@Test
	fun `the VPN can be stopped before the service is created`() = runBlocking {
		ShadowVpnService.setPrepareResult(null)
		val context = RuntimeEnvironment.getApplication()
		context.getSharedPreferences("vpn", Context.MODE_PRIVATE).edit().putString("host", "192.0.2.1").putInt("port", 8388).commit()
		val vpn = context.app.vpn
		val start = launch { vpn.start() }
		yield()
		assertEquals(Run.STARTING, vpn.state().run)
		vpn.stop()
		start.join()
		val service = Robolectric.buildService(Tunnel::class.java).create().startCommand(0, 1).get()
		assertTrue(shadowOf(service).isStoppedBySelf)
		assertEquals(Run.OFF, vpn.state().run)
	}

	@Test
	fun `the VPN is only resumed in its mode`() {
		ShadowVpnService.setPrepareResult(null)
		val context = RuntimeEnvironment.getApplication()
		context.getSharedPreferences("vpn", Context.MODE_PRIVATE).edit().putBoolean("on", true).commit()
		context.getSharedPreferences("app", Context.MODE_PRIVATE).edit().putString("mode", "BPF").commit()
		context.sendBroadcast(Intent(Intent.ACTION_BOOT_COMPLETED))
		shadowOf(Looper.getMainLooper()).idle()
		assertNull(shadowOf(context).nextStartedService)
	}

	private fun store(scope: CoroutineScope, fake: FakeModule) =
		Store(RuntimeEnvironment.getApplication(), mapOf(Mode.BPF to Module(fake, KEY_FILE)), scope, Packages(RuntimeEnvironment.getApplication())) { Kind.WRONG }

	@Test
	fun `the previous mode is also stopped if it is not running`() = runBlocking {
		val vpn = FakeVpn()
		val store = Store(RuntimeEnvironment.getApplication(), mapOf(Mode.VPN to vpn, Mode.BPF to Module(FakeModule(), KEY_FILE)), this, Packages(RuntimeEnvironment.getApplication())) { Kind.WRONG }
		assertNull(store.choose(Mode.VPN))
		assertNull(store.choose(Mode.BPF))
		assertEquals(listOf("stop"), vpn.asked)
	}

	@Test
	fun `the last tap takes effect during a slow start`() = runBlocking {
		val fake = FakeModule().apply { server("a.example") }
		val store = store(this, fake)
		assertNull(store.choose(Mode.BPF))
		val slow = CompletableDeferred<Unit>()
		fake.connected = slow
		store.switch(true)
		yield()
		assertEquals(Look.WAIT, store.home.look)
		store.switch(false)
		repeat(9) { yield() }
		assertEquals(Look.OFF, store.home.look)
		slow.complete(Unit)
		repeat(9) { yield() }
		assertEquals("off", fake.state.value.getString("run"))
		assertEquals(Look.OFF, store.home.look)
	}

	@Test
	fun `an interrupted start is not a failure`() = runBlocking {
		val fake = FakeModule().apply { server("a.example") }
		val store = store(this, fake)
		assertNull(store.choose(Mode.BPF))
		fake.connected = CompletableDeferred()
		store.switch(true)
		yield()
		fake.run("app stop", "")
		repeat(9) { yield() }
		assertNull(store.problem)
		assertEquals(Look.OFF, store.home.look)
	}

	@Test
	fun `rejected routes are reverted`() = runBlocking {
		val fake = FakeModule().apply { server("a.example") }
		val store = store(this, fake)
		store.choose(Mode.BPF)
		val old = store.routes
		fake.errors["app routes set"] = "too-many"
		assertEquals(Problem.OTHER, store.setRoutes(old.copy(default = Route.DIRECT)))
		assertEquals(old, store.routes)
	}

	@Test
	fun `routes are copied without access to the module`() = runBlocking {
		val fake = FakeModule().apply { server("a.example") }
		val tunnel = FakeVpn()
		val app = RuntimeEnvironment.getApplication()
		fun store() = Store(app, mapOf(Mode.BPF to Module(fake, KEY_FILE), Mode.VPN to tunnel), this, Packages(app)) { Kind.WRONG }
		val first = store()
		assertNull(first.choose(Mode.BPF))
		val routes = Routes(Route.DIRECT, mapOf("a.b@0" to Route.BLOCK, "c.d@10" to Route.PROXY))
		assertNull(first.setRoutes(routes))
		// Root access was lost after a system update.
		fake.exit = 127
		val second = store()
		assertFalse(second.sync())
		assertNull(second.choose(Mode.VPN))
		assertEquals(listOf(routes, routes), listOf(tunnel.routes, second.routes))
	}

	@Test
	fun `an interrupted change of the mode does not leave both running`() = runBlocking {
		val fake = FakeModule().apply { server("a.example") }
		val tunnel = FakeVpn().apply { server = Server("a.example", "1", FakeModule.KEY) }
		val app = RuntimeEnvironment.getApplication()
		fun store(scope: CoroutineScope) = Store(app, mapOf(Mode.BPF to Module(fake, KEY_FILE), Mode.VPN to tunnel), scope, Packages(app)) { Kind.WRONG }
		val first = store(this)
		assertNull(first.choose(Mode.VPN))
		tunnel.start()
		tunnel.status.value = tunnel.status.value.copy(guard = Guard.ALWAYS_ON)
		assertTrue(first.sync())
		val change = launch { first.choose(Mode.BPF) { awaitCancellation() } }
		repeat(20) { yield() }
		assertEquals("on", fake.state.value.getString("run"))
		// The process is restarted.
		assertTrue(store(this).sync())
		assertEquals("off", fake.state.value.getString("run"))
		assertEquals(Run.ON, tunnel.status.value.run)
		fake.run("app start", "")
		change.cancelAndJoin()
		assertEquals("off", fake.state.value.getString("run"))
		assertEquals(Mode.VPN, first.mode)
	}

	private companion object {
		val NO_SU = Su({ throw IOException() }, File("/nowhere"), listOf("/nonexistent/su", "-c"))
	}
}
