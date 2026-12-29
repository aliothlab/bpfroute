// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import android.Manifest
import android.content.ComponentName
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Look
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.core.BackendException
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Role
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Run
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.data.Packages
import io.github.aliothlab.approuting.data.Store
import io.github.aliothlab.approuting.data.Su
import java.io.File
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** The parts that talk to the system. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37], application = TestApp::class, qualifiers = "zh-rCN")
class DataTest {
	@get:Rule
	val folder = TemporaryFolder()

	/** Runs [script] where su would run the module's program. */
	private fun su(script: String): Su {
		val program = folder.newFile().apply {
			writeText("#!/bin/sh\n$script\n")
			setExecutable(true)
		}
		return Su(listOf("sh", "-c", program.path))
	}

	private fun problem(su: Su) = runBlocking {
		try {
			Module(su, KEY_FILE).state()
			null
		} catch (e: BackendException) {
			e.problem
		}
	}

	@Test
	fun `what su answers`() {
		assertEquals(Problem.ROOT, problem(Su(listOf("/nonexistent/su", "-c", "x"))))
		assertEquals(Problem.MISSING, problem(Su(listOf("sh", "-c", "/nonexistent/bpfroute"))))
		assertEquals(Problem.OLD_MODULE, problem(su("echo 'unknown command: app' >&2; exit 1")))
		assertEquals(Problem.KERNEL, problem(su("""echo '{"t":"error","code":"kernel","message":"x"}'; exit 1""")))
		assertNull(problem(su("""echo '{"t":"state","v":1,"version":"x","run":"on","net":true}'""")))
	}

	@Test
	fun `data travels on standard input, not in the command`() = runBlocking {
		val seen = folder.newFile()
		val server = Server("203.0.113.7", "8443", FakeModule.KEY)
		Module(su("echo \"$*\" > $seen; cat >> $seen"), KEY_FILE).setServer(server)
		assertEquals("app server set\n${server.text()}", seen.readText())
	}

	@Test
	fun `a command that does not read its input is not an error`() {
		runBlocking { Module(su("exit 0"), KEY_FILE).setServer(Server("x".repeat(200_000), "1", FakeModule.KEY)) }
	}

	@Test
	fun `following ends with the reader and with the command`() = runBlocking {
		val ended = File(folder.root, "ended")
		val module = Module(su("""echo '{"t":"state","v":1,"version":"x","run":"on","net":true}'; cat > /dev/null; touch $ended"""), KEY_FILE)
		assertEquals(Run.ON, module.states().first()?.run)
		for (i in 0..<50) if (!ended.exists()) Thread.sleep(100)
		assertTrue(ended.exists())
		assertEquals(listOf("1", "2"), su("echo 1; echo 2").follow("x").toList())
		assertEquals(emptyList<String>(), Su(listOf("/nonexistent/su", "-c", "x")).follow("x").toList())
	}

	private fun install(name: String, uid: Int, label: String, online: Boolean = true, system: Boolean = false, updated: Boolean = false, icon: Boolean = false, permissions: Int = 0) {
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
				flags = (if (system) ApplicationInfo.FLAG_SYSTEM else 0) or if (updated) ApplicationInfo.FLAG_UPDATED_SYSTEM_APP else 0
			}
		})
		if (icon) ComponentName(name, "Main").let {
			pm.addActivityIfNotPresent(it)
			pm.addIntentFilterForActivity(it, IntentFilter(Intent.ACTION_MAIN).apply { addCategory(Intent.CATEGORY_LAUNCHER) })
		}
	}

	private fun service(name: String, action: String) = ComponentName(name, "Service").let {
		val pm = shadowOf(RuntimeEnvironment.getApplication().packageManager)
		pm.addServiceIfNotPresent(it)
		pm.addIntentFilterForService(it, IntentFilter(action))
	}

	@Test
	fun `the list has one row per uid that may use the network`() {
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
		install("com.android.settings", 1_000, "设置", system = true, icon = true)
		install("com.android.keychain", 1_000, "密钥链", system = true)
		val all = Packages(RuntimeEnvironment.getApplication()).load(emptyList()).associateBy { it.uid }

		assertFalse(10_101 in all)
		assertEquals(listOf("微信", "weixin", "wx"), all.getValue(10_100).let { listOf(it.label, it.sound.full, it.sound.initials) })
		assertFalse(all.getValue(10_100).preinstalled)
		assertEquals("下载管理器", all.getValue(10_112).label)
		assertTrue(all.getValue(10_112).preinstalled)
		assertFalse(all.getValue(10_113).preinstalled)
		assertFalse(all.getValue(10_114).preinstalled)
		assertEquals(listOf(5L, 0L, 0L), listOf(10_100, 10_113, 10_114).map { all.getValue(it).installed })
		assertEquals("通话服务" to Role.PHONE, all.getValue(10_207).let { it.label to it.role })
		assertEquals("移动网络服务" to Role.NETWORK, all.getValue(10_143).let { it.label to it.role })
		assertEquals("电话" to Role.PHONE, all.getValue(1_001).let { it.label to it.role })
		assertEquals("系统", all.getValue(1_000).label)
		assertEquals("com.android.settings", all.getValue(1_000).members.first().packageName)
		assertTrue(all.getValue(1_000).preinstalled && all.getValue(1_000).core)
	}

	@Test
	fun `what the system does not show is in the list all the same`() {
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

	private fun store(scope: CoroutineScope, fake: FakeModule) =
		Store(RuntimeEnvironment.getApplication(), mapOf(Mode.BPF to Module(fake, KEY_FILE)), scope, Packages(RuntimeEnvironment.getApplication()))

	@Test
	fun `the last tap wins, however long a start takes`() = runBlocking {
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
	fun `a start that something else stops is not a failure`() = runBlocking {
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
	fun `routes that the module refuses are taken back`() = runBlocking {
		val fake = FakeModule().apply { server("a.example") }
		val store = store(this, fake)
		store.choose(Mode.BPF)
		val old = store.routes
		fake.errors["app routes set"] = "too-many"
		assertEquals(Problem.OTHER, store.setRoutes(old.copy(default = Route.DIRECT)))
		assertEquals(old, store.routes)
	}
}
