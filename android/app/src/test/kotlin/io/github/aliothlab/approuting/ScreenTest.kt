// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import android.app.LocaleManager
import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.content.res.Configuration
import android.graphics.drawable.ColorDrawable
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.LinkProperties
import android.os.LocaleList
import android.os.SystemClock
import android.provider.Settings
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.TouchInjectionScope
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.click
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollToKeyAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isPopup
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performScrollToKey
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipe
import androidx.compose.ui.test.swipeLeft
import androidx.compose.ui.test.swipeRight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import io.github.aliothlab.approuting.core.BackendException
import io.github.aliothlab.approuting.core.Cause
import io.github.aliothlab.approuting.core.Denial
import io.github.aliothlab.approuting.core.Guard
import io.github.aliothlab.approuting.core.Health
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Reason
import io.github.aliothlab.approuting.core.Resolver
import io.github.aliothlab.approuting.core.Run
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.core.Status
import io.github.aliothlab.approuting.data.AppList
import io.github.aliothlab.approuting.data.Store
import io.github.aliothlab.approuting.ui.AppIcon
import io.github.aliothlab.approuting.ui.LocalIcons
import java.util.Locale
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.util.ReflectionHelpers

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [37], application = TestApp::class, qualifiers = "zh-rCN-w412dp-h892dp-xhdpi")
class ScreenTest {
	@get:Rule
	val screen = createAndroidComposeRule<MainActivity>()
	private val app get() = RuntimeEnvironment.getApplication() as TestApp
	private val module get() = app.module

	/** Prefers text in dialogs and sheets above the page. */
	private fun text(s: String): SemanticsNodeInteraction {
		val over = hasText(s) and hasAnyAncestor(isDialog())
		return if (screen.onAllNodes(over).fetchSemanticsNodes().isNotEmpty()) screen.onNode(over) else screen.onNodeWithText(s)
	}
	private fun tap(s: String) = text(s).performClick().also { screen.waitForIdle() }
	/** Waits for content that another thread loads. waitForIdle() does not include such threads. */
	private fun await(s: String, substring: Boolean = false) = screen.waitUntil(10_000) { screen.onAllNodesWithText(s, substring).fetchSemanticsNodes().isNotEmpty() }
	private fun awaitRow(key: Any) = screen.waitUntil(10_000) { runCatching { list().performScrollToKey(key) }.isSuccess }
	private fun button(name: String) = screen.onNodeWithContentDescription(name)
	private fun back() = screen.activityRule.scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }.also { screen.waitForIdle() }
	private fun list() = screen.onNode(hasScrollToKeyAction())
	/** Scrolls to an app and ensures that it is not covered by the sticky title. */
	private fun find(uid: Int) = list().run { performScrollToIndex(fetchSemanticsNode().config[SemanticsProperties.IndexForKey](uid) - 1) }
	private fun gone(s: String) = screen.onAllNodesWithText(s).assertCountEquals(0)
	private fun asked(what: String) = module.asked.count { it.first == what }

	private fun changeDefault(route: String) {
		tap("默认出站")
		tap(route)
		tap("继续")
	}

	/** A phone with a configured server and routes. */
	private fun ready(run: String = "on") {
		app.sample(run)
		tap("BPF")
	}

	@Test
	fun `root is not requested before a mode is selected`() {
		text("选择运行模式").assertIsDisplayed()
		button("分流").assertIsNotEnabled()
		assertEquals(emptyList<Any>(), module.asked)
	}

	@Test
	fun `problems of a mode are explained in the selection`() {
		for ((exit, code, says) in listOf(
			Triple(Module.NO_ROOT, null, "未获得 root 权限。请在 KernelSU 中授权，然后重试。"),
			Triple(127, "kernelsu", "需要 KernelSU 3.3.2 或更高版本"),
			Triple(127, "late-load", "不支持 KernelSU 的越狱模式"),
			Triple(127, "corrupt", "模块安装失败"),
			Triple(1, null, "模块安装失败"),
			Triple(0, "kernel", "内核不支持 BPF 模式"),
		)) {
			module.installs = { false }
			module.installer = listOf("""{"t":"error","code":"$code"}""")
			module.exit = exit
			module.errors.clear()
			if (exit == 0) module.errors["app state"] = code!!
			tap("BPF")
			text(says).assertIsDisplayed()
			text("选择运行模式").assertIsDisplayed()
		}
	}

	@Test
	fun `a server is added manually`() {
		tap("BPF")
		tap("手动输入")
		text("保存").assertIsNotEnabled()
		val fields = screen.onAllNodes(hasSetTextAction())
		fields[0].performTextInput("vps.example.com")
		text("服务器域名解析（直连）").assertIsDisplayed()
		fields[1].performTextInput("84x43")
		fields[1].performTextReplacement("8443")
		fields[2].performTextInput("short")
		tap("保存")
		text("密码无效。应为 Base64 编码的 32 字节密钥。").assertIsDisplayed()
		assertEquals(0, asked("app server test"))
		fields[2].performTextReplacement(FakeModule.KEY)
		tap("保存")
		assertEquals(1, asked("app server test"))
		assertEquals("host vps.example.com\nport 8443\nkey ${FakeModule.KEY}\nend\n", module.asked.single { it.first == "app server set" }.second)
		text("准备就绪").assertIsDisplayed()
		text("所有应用默认走代理，也可以单独设置").assertIsDisplayed()
		screen.shoot("home-ready")
		text("vps.example.com").assertExists()
		// No settings were changed automatically.
		assertEquals(0, asked("app routes set") + asked("app start"))
		button("分流").performClick()
		screen.waitForIdle()
		text("运行中").assertIsDisplayed()
		button("分流").performClick()
		screen.waitForIdle()
		text("已停止").assertIsDisplayed()
	}

	@Test
	fun `routes can be set before the server`() {
		tap("BPF")
		screen.shoot("home-server")
		gone("连接")
		text("应用").performScrollTo()
		tap("应用")
		tap("微博")
		tap("直连")
		assertEquals(mapOf("com.example.a10107@0" to "direct"), module.routes.toMap())
		changeDefault("直连")
		assertEquals("direct", module.default)
		back()
		text("添加服务器").assertIsDisplayed()
	}

	@Test
	fun `a server that does not respond can be saved`() {
		module.errors["app server test"] = "silent"
		tap("BPF")
		app.getSystemService(ClipboardManager::class.java)
			.setPrimaryClip(ClipData.newPlainText(null, "ss://2022-blake3-aes-256-gcm:${FakeModule.KEY.replace("=", "%3D")}@203.0.113.7:8443"))
		tap("从剪贴板导入")
		text("服务器无响应。请检查密码和设备时间。").assertIsDisplayed()
		screen.shoot("server-refused")
		assertEquals(0, asked("app server set"))
		tap("仍然保存")
		assertEquals("203.0.113.7", module.host)
	}

	@Test
	fun `without a network the server is not tested`() {
		module.set("run" to "on", "net" to false)
		module.server("old.example")
		tap("BPF")
		tap("服务器")
		screen.onAllNodes(hasSetTextAction())[0].performTextReplacement("203.0.113.9")
		val before = asked("app server test")
		tap("保存")
		assertEquals(before, asked("app server test"))
		assertEquals("203.0.113.9", module.host)
	}

	@Test
	fun `an empty clipboard is reported`() {
		tap("BPF")
		tap("从剪贴板导入")
		text("剪贴板中没有 ss:// 链接").assertIsDisplayed()
	}

	@Test
	fun `an existing server is adopted`() {
		module.mine = false
		ready("off")
		assertEquals(1, asked("app server adopt"))
		text("已停止").assertIsDisplayed()
		text("停止期间，应用的联网限制不生效").assertIsDisplayed()
		screen.shoot("home-off")
	}

	@Test
	fun `turning on and off`() {
		ready("off")
		button("分流").assertIsOff().performClick()
		screen.waitForIdle()
		button("分流").assertIsOn()
		text("运行中").assertIsDisplayed()
		screen.shoot("home-on")
		button("分流").performClick()
		screen.waitForIdle()
		text("已停止").assertIsDisplayed()
		assertEquals("off", module.state.value.getString("run"))
	}

	@Test
	fun `the home page shows every state`() {
		ready()
		for ((name, fields, says) in listOf(
			Triple("offline", arrayOf<Pair<String, Any?>>("net" to false), "无网络连接"),
			Triple("server", arrayOf("net" to true, "server" to "unreachable"), "无法连接服务器"),
			Triple("name", arrayOf("server" to "unresolved"), "无法解析服务器域名"),
			Triple("reply", arrayOf("server" to "silent"), "服务器无响应"),
			Triple("hold", arrayOf("run" to "hold"), "模式切换未完成"),
			Triple("config", arrayOf("run" to "bad"), "配置文件有误"),
			Triple("disabled", arrayOf("run" to "on", "server" to "ok", "module" to "disabled"), "模块已在 KernelSU 中停用，重启后分流失效"),
			Triple("removed", arrayOf("module" to "removed"), "模块已在 KernelSU 中卸载，重启后分流失效"),
			Triple("stale", arrayOf("module" to "ok", "version" to "old"), "模块更新失败，仍在运行旧版本"),
			Triple("later", arrayOf("module" to "restart"), "重启后完成模块更新"),
			Triple("off-disabled", arrayOf("run" to "down", "module" to "disabled"), "模块已停用"),
			Triple("restart", arrayOf("module" to "restart"), "需要重启设备"),
		)) {
			module.set(*fields)
			screen.waitForIdle()
			text(says).assertIsDisplayed()
			screen.shoot("home-$name")
		}
		module.set("run" to "starting")
		screen.mainClock.autoAdvance = false
		screen.mainClock.advanceTimeBy(1500)
		text("正在启动…").assertIsDisplayed()
		screen.shoot("home-starting")
	}

	@Test
	fun `revoked root access is reported until it is restored`() {
		ready()
		module.exit = Module.NO_ROOT
		screen.runOnIdle { app.store.retry() }
		screen.waitForIdle()
		text("未获得 root 权限").assertIsDisplayed()
		button("分流").performClick()
		screen.waitForIdle()
		text("更改设置需要 root 权限").assertIsDisplayed()
		assertEquals(0, asked("app stop"))
		module.exit = 0
		tap("重试")
		text("运行中").assertIsDisplayed()
	}

	@Test
	fun `a failed start is explained`() {
		ready("off")
		module.errors["app start"] = "kernel"
		button("分流").performClick()
		screen.waitForIdle()
		text("启动失败").assertIsDisplayed()
		text("内核不支持 BPF 模式").assertIsDisplayed()
	}

	@Test
	fun `first installation until the reboot`() {
		module.exit = 127
		module.installed = CompletableDeferred()
		module.installs = {
			module.exit = 0
			module.set("run" to "down", "module" to "restart", "version" to module.packed)
			true
		}
		text("BPF").performClick()
		screen.mainClock.advanceTimeBy(300)
		text("正在安装模块…").assertIsDisplayed()
		module.installed.complete(Unit)
		screen.waitForIdle()
		text("添加服务器").assertIsDisplayed()
		module.server("sg.example.net")
		screen.runOnIdle { app.store.retry() }
		screen.waitForIdle()
		text("需要重启设备").assertIsDisplayed()
		text("应用").assertIsDisplayed()
		tap("重启")
		assertEquals(1, asked("restart"))
		assertEquals(1, asked("install"))
	}

	@Test
	fun `progress and failure of an update are shown`() {
		ready()
		module.set("version" to "old")
		module.installed = CompletableDeferred()
		val works = module.installs
		module.installs = { false }
		module.installer = listOf("""{"t":"error","code":"kernelsu"}""")
		screen.mainClock.autoAdvance = false
		screen.runOnIdle { app.store.retry() }
		screen.mainClock.advanceTimeBy(1500)
		text("正在安装模块…").assertIsDisplayed()
		screen.shoot("home-installing")
		module.installed.complete(Unit)
		screen.mainClock.autoAdvance = true
		screen.waitForIdle()
		text("运行中").assertIsDisplayed()
		text("模块更新失败，仍在运行旧版本").assertIsDisplayed()
		tap("重试")
		text("需要 KernelSU 3.3.2 或更高版本").assertIsDisplayed()
		text("运行中").assertIsDisplayed()
		module.installs = works
		tap("重试")
		gone("模块更新失败，仍在运行旧版本")
		text("运行中").assertIsDisplayed()
	}

	@Test
	fun `a disabled or removed module can be restored`() {
		ready()
		module.set("module" to "disabled")
		screen.waitForIdle()
		tap("恢复")
		text("运行中").assertIsDisplayed()
		gone("恢复")
		// removed, after a reboot
		module.exit = 127
		screen.runOnIdle { app.store.retry() }
		screen.waitForIdle()
		text("未安装 bpfroute 模块").assertIsDisplayed()
		assertEquals(0, asked("install"))
		tap("安装")
		text("运行中").assertIsDisplayed()
	}

	private fun apps() {
		ready()
		tap("应用")
	}

	/** Selects the filter of the app list. */
	private fun list(which: String, now: String = "用户应用") {
		list().performScrollToKey("sort")
		tap(now)
		screen.onNode(hasText(which) and hasAnyAncestor(isPopup())).performClick()
		screen.waitForIdle()
	}

	@Test
	fun `changing the route of an app`() {
		apps()
		screen.shoot("apps")
		find(10_109)
		tap("GitHub")
		text("默认").assertIsSelected()
		screen.shoot("route")
		tap("直连")
		assertEquals("direct", module.routes["com.example.a10110@0"])
		gone("禁止联网，包括局域网")
	}

	@Test
	fun `a rejected change is reverted`() {
		apps()
		module.errors["app routes set"] = "syntax"
		tap("微博")
		tap("默认")
		text("保存失败").assertIsDisplayed()
		assertEquals("no-network", module.routes["com.example.a10107@0"])
		text("禁止联网").assertIsDisplayed()
	}

	@Test
	fun `blocking components for calls requires confirmation`() {
		apps()
		find(10_207)
		tap("通话服务")
		text("com.qti.xdivert").assertIsDisplayed()
		screen.shoot("route-shared")
		tap("默认")
		assertFalse("com.qti.phone@0" in module.routes)
		tap("通话服务")
		tap("禁止联网")
		text("更改“通话服务”的出站？").assertIsDisplayed()
		text("通话、短信和 WLAN 通话可能无法使用。").assertIsDisplayed()
		screen.shoot("confirm")
		tap("取消")
		assertFalse("com.qti.phone@0" in module.routes)
		tap("通话服务")
		tap("禁止联网")
		tap("继续")
		assertEquals("no-network", module.routes["com.qti.phone@0"])
	}

	@Test
	fun `the core of the system can have a route`() {
		apps()
		assertTrue(runCatching { list().performScrollToKey(1_000) }.isFailure)
		list("系统应用")
		find(1_000)
		tap("Android 系统")
		text("默认").assertIsSelected()
		tap("显示全部")
		text("com.android.core11").performScrollTo().assertIsDisplayed()
		screen.shoot("route-core")
		text("直连").performScrollTo()
		tap("直连")
		assertEquals("direct", module.routes["com.android.core0@0"])
		find(1_000)
		tap("Android 系统")
		text("禁止联网").performScrollTo()
		tap("禁止联网")
		text("系统服务将无法联网，时间也无法自动同步。误差超过 30 秒后，代理将无法连接。").assertIsDisplayed()
	}

	@Test
	fun `an app that cannot connect through the proxy is marked`() {
		ready()
		screen.onAllNodes(hasText("无法通过代理连接", substring = true)).assertCountEquals(0)
		module.troubles.value = listOf(FakeModule.trouble(10_109, 5, "api.github.com"), FakeModule.trouble(10_130, 3, null), FakeModule.trouble(0, 9, null))
		screen.waitForIdle()
		text("运行中").assertIsDisplayed()
		text("2 个应用无法通过代理连接").assertExists()
		screen.shoot("home-trouble")
		tap("应用")
		// Including hidden ones.
		text("下载管理器").assertIsDisplayed()
		text("最近 5 个连接无响应").assertIsDisplayed()
		screen.shoot("apps-trouble")
		tap("GitHub")
		screen.onNode(hasText("最近一个是 api.github.com", substring = true)).assertIsDisplayed()
		screen.shoot("route-trouble")
		tap("直连")
		module.troubles.value = emptyList()
		screen.waitForIdle()
		gone("最近 5 个连接无响应")
		gone("无法通过代理连接")
		text("“GitHub”已改为直连").assertIsDisplayed()
	}

	private fun top(name: String) = text(name).getUnclippedBoundsInRoot().top

	@Test
	fun `a changed row moves to its group and back`() {
		apps()
		for (group in listOf("仅局域网", "直连")) assertTrue(top("禁止联网") < screen.onAllNodesWithText(group).onLast().getUnclippedBoundsInRoot().top)
		assertTrue(top("微博") < top("仅局域网"))
		tap("微博")
		tap("仅局域网")
		text("“微博”已改为仅局域网").assertIsDisplayed()
		gone("禁止联网")
		assertTrue(top("仅局域网") < top("美团") && top("美团") < top("微博"))
		tap("撤销")
		assertTrue(top("禁止联网") < top("微博") && top("微博") < top("仅局域网"))
		// A route equal to the default has its own group.
		tap("微博")
		screen.onAllNodes(hasText("代理") and hasAnyAncestor(isDialog())).onLast().performClick()
		screen.waitForIdle()
		list().performScrollToKey("section PROXY")
		text("微博").assertIsDisplayed()
		list().performScrollToKey("section default")
		text("默认（代理）").assertIsDisplayed()
		screen.shoot("apps-groups")
	}

	/** The title of a group and its lower edge. The sticky title is the last one. */
	private fun head(name: String) = screen.onAllNodes(hasText(name) and hasText("个应用", substring = true)).onLast()
	private fun SemanticsNodeInteraction.bottom() = getUnclippedBoundsInRoot().bottom

	@Test
	fun `the title of a group changes if the order of the apps does not`() {
		apps()
		tap("美团")
		tap("直连")
		tap("微博")
		tap("仅局域网")
		text("仅局域网").assertIsDisplayed()
		gone("禁止联网")
	}

	@Test
	fun `titles of groups are sticky`() {
		apps()
		head("禁止联网").assert(hasText("1 个应用"))
		list().performScrollToKey(10_104)
		val still = head("直连").getUnclippedBoundsInRoot()
		screen.shoot("apps-heading")
		list().performScrollToKey(10_105)
		assertEquals(still, head("直连").getUnclippedBoundsInRoot())
		// The next title displaces it from below.
		val next = head("默认（代理）").getUnclippedBoundsInRoot().top
		list().performTouchInput { swipe(center, center.copy(y = center.y - (next - still.top).toPx() + 20.dp.toPx()), 2000) }
		screen.waitForIdle()
		screen.shoot("apps-heading-pushed")
		val top = head("默认（代理）").getUnclippedBoundsInRoot().top
		if (top > still.top && top < still.bottom) assertEquals(top.value, head("直连").bottom().value, 1f)
		list().performScrollToKey(10_111)
		assertEquals(still.top, head("默认（代理）").getUnclippedBoundsInRoot().top)
	}

	@Test
	fun `collapsed groups are saved`() {
		apps()
		list().performScrollToKey(10_104)
		val still = head("直连").getUnclippedBoundsInRoot().top
		head("直连").performClick()
		screen.waitForIdle()
		// The next group follows directly, and the title does not move.
		assertEquals(still, head("直连").getUnclippedBoundsInRoot().top)
		gone("淘宝")
		assertTrue(head("默认（代理）").getUnclippedBoundsInRoot().top - head("直连").bottom() < 8.dp)
		screen.shoot("apps-folded")
		// Collapsed rows are not selected.
		button("更多选项").performClick()
		screen.waitForIdle()
		tap("选择多个应用")
		tap("全选")
		tap("更改出站")
		screen.onAllNodes(hasText("仅局域网") and hasAnyAncestor(isDialog())).onLast().performClick()
		screen.waitForIdle()
		assertEquals("direct", module.routes["com.example.a10104@0"])
		tap("撤销")
		// A search includes all groups.
		screen.onNode(hasSetTextAction()).performTextInput("淘宝")
		screen.waitForIdle()
		screen.onAllNodesWithText("淘宝").onLast().assertIsDisplayed()
		screen.onNode(hasSetTextAction()).performTextClearance()
		back()
		tap("应用")
		gone("淘宝")
		head("直连").performClick()
		screen.waitForIdle()
		find(10_103)
		text("淘宝").assertIsDisplayed()
	}

	@Test
	fun `other rows keep their position when one moves`() {
		apps()
		for (first in listOf("section DIRECT", 10_103)) {
			list().performScrollToKey(first)
			val before = top("网易云音乐")
			// Its upper part is covered by the sticky title.
			text("淘宝").performTouchInput { click(bottomCenter.copy(y = bottom - 4.dp.toPx())) }
			screen.waitForIdle()
			screen.onAllNodes(hasText("仅局域网") and hasAnyAncestor(isDialog())).onLast().performClick()
			screen.waitForIdle()
			assertEquals("lan-only", module.routes["com.example.a10104@0"])
			assertEquals(before, top("网易云音乐"))
			tap("撤销")
			text("淘宝").assertIsDisplayed()
			assertEquals(before, top("网易云音乐"))
		}
	}

	@Test
	fun `sort orders can be reversed and are saved`() {
		apps()
		fun choose(from: String, to: String) {
			tap(from)
			screen.shoot("sort")
			screen.onAllNodesWithText(to).onLast().performClick()
			screen.waitForIdle()
		}
		button("反转顺序").assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "升序"))
		button("反转顺序").performClick()
		screen.waitForIdle()
		button("反转顺序").assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "降序"))
		text("默认（代理）").assertIsDisplayed()
		gone("微博")
		screen.shoot("apps-reversed")
		choose("按出站", "按名称")
		gone("默认（代理）")
		text("哔哩哔哩").assertIsDisplayed()
		screen.shoot("apps-name")
		button("反转顺序").performClick()
		screen.waitForIdle()
		text("YouTube").assertIsDisplayed()
		choose("按名称", "按安装时间")
		button("反转顺序").assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "降序"))
		screen.shoot("apps-installed")
		button("反转顺序").performClick()
		screen.waitForIdle()
		back()
		tap("应用")
		text("按安装时间").assertIsDisplayed()
		button("反转顺序").assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "升序"))
	}

	@Test
	fun `a system app reset to the default remains visible`() {
		apps()
		find(10_207)
		tap("通话服务")
		tap("默认")
		find(10_207)
		text("通话服务").assertIsDisplayed()
		back()
		tap("应用")
		assertTrue(runCatching { list().performScrollToKey(10_207) }.isFailure)
	}

	@Test
	fun `the first page waits for its data`() {
		app.sample("off")
		app.getSharedPreferences("app", 0).edit().putString("mode", "BPF").commit()
		val store = Store(app, app.backends(), CoroutineScope(Dispatchers.Unconfined), app.catalog(), app::kind)
		assertFalse(store.ready)
		runBlocking { store.sync() }
		assertFalse(store.ready)
		runBlocking { store.loadApps() }
		assertTrue(store.ready)
	}

	@Test
	fun `manually written rules are reported as the reason`() {
		apps()
		module.errors["app routes set"] = "custom"
		tap("微博")
		tap("直连")
		text("bpfroute.conf 中有 App 不支持的规则（如域名或 IP 规则）。请删除这些规则，然后重试。").assertIsDisplayed()
	}

	@Test
	fun `icons are reset when a row is reused`() {
		ready()
		val (one, other) = app.store.apps!!.take(2)
		var shown by mutableStateOf(one)
		screen.runOnUiThread {
			screen.activity.setContent { CompositionLocalProvider(LocalIcons provides app.icons) { AppIcon(shown, Modifier.testTag("icon")) } }
		}
		fun picture() = screen.onNodeWithTag("icon").captureToImage().toPixelMap().buffer.toList()
		val before = picture()
		screen.runOnIdle { shown = other }
		assertNotEquals(before, picture())
	}

	@Test
	fun `search`() {
		apps()
		val field = screen.onNode(hasSetTextAction())
		field.performTextInput("wx")
		screen.waitForIdle()
		screen.onAllNodesWithText("微信").assertCountEquals(2)
		screen.shoot("search")
		field.performTextReplacement("xdivert")
		text("包含“com.qti.xdivert”").assertIsDisplayed()
		field.performTextReplacement("abc")
		text("没有与“abc”匹配的应用").assertIsDisplayed()
		screen.shoot("search-none")
		// the search includes apps that are not displayed
		field.performTextReplacement("soundpicker")
		text("下载管理器").assertIsDisplayed()
		back()
		text("应用").assertIsDisplayed()
		gone("没有与“soundpicker”匹配的应用")
	}

	@Test
	fun `selecting several apps`() {
		apps()
		val way = top("哔哩哔哩") - top("微博")
		text("微博").performTouchInput {
			down(center)
			advanceEventTime(700)
			moveBy(androidx.compose.ui.geometry.Offset(0f, 1f))
		}
		screen.waitForIdle()
		screen.onAllNodesWithText("1 个应用").onFirst().assertExists()
		text("微博").performTouchInput {
			moveBy(androidx.compose.ui.geometry.Offset(0f, way.toPx()))
			up()
		}
		screen.waitForIdle()
		screen.onAllNodesWithText("3 个应用").onFirst().assertExists()
		screen.shoot("pick")
		tap("更改出站")
		screen.shoot("pick-route")
		screen.onAllNodes(hasText("代理") and hasAnyAncestor(isDialog())).onLast().performClick()
		screen.waitForIdle()
		assertEquals(3, module.routes.values.count { it == "proxy" })
		text("已更改 3 个应用").assertIsDisplayed()
		tap("撤销")
		assertEquals("no-network", module.routes["com.example.a10107@0"])
		assertEquals(0, module.routes.values.count { it == "proxy" })
	}

	@Test
	fun `select all and invert`() {
		apps()
		button("更多选项").performClick()
		screen.waitForIdle()
		tap("选择多个应用")
		text("更改出站").assertIsNotEnabled()
		tap("反选")
		text("更改出站").assertIsEnabled()
		tap("反选")
		text("更改出站").assertIsNotEnabled()
		tap("全选")
		text("更改出站").assertIsEnabled()
		tap("全选")
		text("更改出站").assertIsNotEnabled()
		back()
		gone("全选")
		text("搜索应用").assertIsEnabled()
	}

	@Test
	fun `changing the default route`() {
		apps()
		tap("默认出站")
		text("可以按应用允许访问局域网").assertIsDisplayed()
		screen.shoot("default")
		tap("代理")
		gone("继续")
		tap("默认出站")
		tap("直连")
		text("将默认出站改为直连？").assertIsDisplayed()
		gone("推送通知和系统更新可能无法使用。")
		tap("取消")
		assertEquals(0, asked("app routes set"))
		changeDefault("直连")
		assertEquals("direct", module.default)
		text("默认出站已改为直连").assertIsDisplayed()
		tap("撤销")
		assertEquals("proxy", module.default)
	}

	@Test
	fun `blocking all other apps`() {
		apps()
		for ((name, route) in listOf("仅局域网" to "lan-only", "禁止联网" to "no-network")) {
			tap("默认出站")
			tap(name)
			text("将默认出站改为$name？").assertIsDisplayed()
			text("适用于所有没有单独设置的应用，包括系统组件和以后安装的应用。").assertIsDisplayed()
			text("推送通知和系统更新可能无法使用。").assertIsDisplayed()
			if (route == "lan-only") {
				// components for calls are included in the same question
				text("通话、短信和 WLAN 通话可能无法使用。").assertIsDisplayed()
				screen.shoot("default-confirm")
			}
			tap("继续")
			gone("继续")
			assertEquals(route, module.default)
		}
		screen.onNode(hasText("默认出站") and hasText("禁止联网")).assertIsDisplayed()
	}

	@Test
	fun `changes are confirmed for ten seconds`() {
		apps()
		tap("默认出站")
		tap("直连")
		screen.mainClock.autoAdvance = false
		text("继续").performClick()
		screen.mainClock.advanceTimeBy(9_000)
		text("撤销").assertIsDisplayed()
		screen.mainClock.advanceTimeBy(3_000)
		gone("撤销")
		assertEquals("direct", module.default)
	}

	@Test
	fun `confirmations can be swiped away in both directions`() {
		apps()
		for ((route, swipe) in listOf<Pair<String, TouchInjectionScope.() -> Unit>>("直连" to { swipeRight() }, "代理" to { swipeLeft() })) {
			changeDefault(route)
			text("默认出站已改为$route").performTouchInput(swipe)
			screen.waitForIdle()
			gone("撤销")
		}
		assertEquals("proxy", module.default)
	}

	private fun activity() {
		app.connections()
		ready()
		tap("连接")
		await("清除")
	}

	@Test
	fun `network activity and matching rule`() {
		activity()
		text("系统进程").assertIsDisplayed()
		screen.shoot("activity")
		tap("GitHub")
		text("代理 · 2 个连接 · 9 分钟前").assertIsDisplayed()
		screen.shoot("activity-app")
		tap("api.github.com")
		text("203.0.113.3:443").assertIsDisplayed()
		screen.shoot("activity-host")
		tap("规则 2")
		text("拦截系统的 DoT 和 DoH，以便接管 DNS 查询").assertIsDisplayed()
		text("通话、短信、WLAN 登录和时间同步").assertIsDisplayed()
		screen.shoot("rules")
		repeat(4) { back() }
		text("运行中").assertIsDisplayed()
	}

	@Test
	fun `connections of uninstalled apps are removed`() {
		app.connections()
		ready()
		// installed after the list was loaded
		module.packages += Installed("com.example.new", 10_999, null)
		tap("连接")
		await("UID 10999")
		tap("GitHub")
		tap("api.github.com")
		text("203.0.113.3:443").assertIsDisplayed()
		module.packages = module.packages.filter { it.uid !in setOf(10_109, 10_999) }
		screen.activityRule.scenario.moveToState(Lifecycle.State.CREATED).moveToState(Lifecycle.State.RESUMED)
		// The pages of the app are closed.
		await("清除")
		gone("GitHub")
		gone("UID 10999")
		text("系统进程").assertIsDisplayed()
	}

	@Test
	fun `the VPN mode distinguishes uninstalled apps from hidden ones`() {
		vpn()
		fun begin(id: Int, uid: Int) = """{"t":"begin","id":$id,"ts":1798460000,"proto":"tcp","dst":"203.0.113.9","dport":443,"uid":$uid,"for_uid":null,"process":null,"out":1,"rule":2,"gen":1,"name":null}"""
		app.tunnel.lines = listOf(FakeModule.HELLO, begin(1, 10_338), begin(2, 10_339), FakeModule.NOW)
		tap("连接")
		await("未知应用（UID 10338）")
		app.tunnel.status.value = app.tunnel.status.value.copy(removed = setOf(10_339))
		screen.waitForIdle()
		text("未知应用（UID 10338）").assertIsDisplayed()
		gone("未知应用（UID 10339）")
	}

	@Test
	fun `records keep their outbound`() {
		activity()
		list().performScrollToKey(10_100)
		text("直连、代理 · 7 分钟前").assertIsDisplayed()
		screen.onNode(hasText("微信") and hasText("直连、代理", substring = true)).performClick()
		screen.waitForIdle()
		text("直连 · 1 个连接 · 7 分钟前").assertIsDisplayed()
		text("代理 · 1 个连接 · 9 分钟前").assertIsDisplayed()
		screen.shoot("activity-changed")
		tap("代理 · 1 个连接 · 9 分钟前")
		text("代理").assertIsDisplayed()
		text("203.0.113.1:443").assertIsDisplayed()
		gone("203.0.113.13:443")
		screen.shoot("activity-changed-host")
	}

	@Test
	fun `connections on behalf of another app are shown for both`() {
		activity()
		list().performScrollToKey(10_111)
		text("代理 · 由“下载管理器”发起 · 8 分钟前").assertIsDisplayed()
		list().performScrollToKey(10_130)
		tap("下载管理器")
		for (whose in listOf("为“Telegram”发起", "为“YouTube”发起")) text(whose).assertIsDisplayed()
		screen.onAllNodesWithText("play.googleapis.com").assertCountEquals(2)
		gone("最近")
		screen.shoot("activity-for")
		screen.onAllNodesWithText("play.googleapis.com").onLast().performClick()
		screen.waitForIdle()
		text("为“YouTube”发起 · 1 个连接").assertIsDisplayed()
		text("203.0.113.8:443").assertIsDisplayed()
		gone("203.0.113.6:443")
		repeat(2) { back() }
		list().performScrollToKey(10_111)
		tap("YouTube")
		text("由“下载管理器”发起").assertIsDisplayed()
		text("代理 · 1 个连接 · 8 分钟前").assertIsDisplayed()
		screen.shoot("activity-by")
	}

	@Test
	fun `apps with the same uid are distinguished by process`() {
		activity()
		tap("通话服务")
		for (who in listOf("com.qti.phone", "com.android.ims.shared", "未知进程")) text(who).assertIsDisplayed()
		screen.onAllNodesWithText("ims.example.net").assertCountEquals(3)
		screen.shoot("activity-shared")
		back()
		tap("系统进程")
		text("netd").assertIsDisplayed()
	}

	@Test
	fun `repeated rejections are one row with a counter`() {
		activity()
		tap("微博")
		text("DNS · 已拒绝 3766 次 · 7 分钟前").assertIsDisplayed()
		text("已拒绝 1 次 · 9 分钟前").assertIsDisplayed()
		screen.shoot("activity-refused")
		tap("192.168.1.1")
		text("已拒绝 3766 次").assertIsDisplayed()
		text("192.168.1.1:53").assertIsDisplayed()
		val times = screen.onNode(hasText("DNS · ", substring = true) and hasText(" · 已拒绝 3766 次", substring = true)).fetchSemanticsNode()
			.config[SemanticsProperties.Text].joinToString()
		assertTrue(times, Regex("""\d\d:\d\d:\d\d–\d\d:\d\d:\d\d""").containsMatchIn(times))
		screen.shoot("activity-refused-host")
	}

	@Test
	fun `activity is filtered and cleared`() {
		activity()
		screen.onAllNodesWithText("已拒绝").onFirst().performClick()
		text("微博").assertIsDisplayed()
		gone("GitHub")
		screen.onAllNodesWithText("直连").onFirst().performClick()
		screen.onNode(hasText("系统进程") and hasText("直连", substring = true)).assertIsDisplayed()
		gone("微博")
		tap("全部")
		text("GitHub").assertIsDisplayed()
		tap("清除")
		await("暂无连接")
		screen.shoot("activity-none")
	}

	@Test
	fun `the server page`() {
		ready()
		tap("服务器")
		text("延迟 86 ms").assertIsDisplayed()
		gone("保存")
		screen.onNode(SemanticsMatcher.expectValue(SemanticsProperties.IsPasswordObfuscated, true)).assertExists()
		screen.shoot("server")
		button("显示密码").performClick()
		screen.onNode(SemanticsMatcher.expectValue(SemanticsProperties.IsPasswordObfuscated, true)).assertDoesNotExist()
	}

	@Test
	fun `the server page does not wait for the key`() {
		vpn()
		app.tunnel.decrypted = CompletableDeferred()
		tap("服务器")
		text("203.0.113.7").assertIsDisplayed()
		text("8443").assertIsDisplayed()
		text("网络默认 DNS").assertDoesNotExist()
		text("正在测试…").assertIsDisplayed()
		gone("保存")
		screen.shoot("server-opening")
		val password = text("密码").getUnclippedBoundsInRoot()
		app.tunnel.decrypted.complete(Unit)
		text("延迟 42 ms").assertIsDisplayed()
		gone("保存")
		assertEquals(password, text("密码").getUnclippedBoundsInRoot())
	}

	@Test
	fun `the server page generates no traffic while routing is off`() {
		ready("off")
		tap("服务器")
		text("服务器地址").assertIsDisplayed()
		screen.onAllNodes(hasText("延迟", substring = true)).assertCountEquals(0)
		assertEquals(0, asked("app server test"))
	}

	@Test
	fun `settings`() {
		ready()
		button("设置").performClick()
		screen.waitForIdle()
		val version = app.packageManager.getPackageInfo(app.packageName, 0).versionName
		text("$version").assertIsDisplayed()
		screen.shoot("settings")
		tap("语言")
		screen.shoot("language")
		tap("English")
		assertEquals("en", app.getSystemService(LocaleManager::class.java).applicationLocales.toLanguageTags())
	}

	@Test
	fun `options of the module`() {
		ready()
		button("设置").performClick()
		screen.waitForIdle()
		val check = screen.onNode(hasText("网络连通性检测") and isToggleable())
		check.assertIsOn()
		text("检测需要登录的 WLAN").assertIsDisplayed()
		screen.shoot("settings-bpf")
		module.errors["app options set"] = "other"
		check.performClick()
		screen.waitForIdle()
		check.assertIsOn()
		text("保存失败").assertIsDisplayed()
		module.errors.clear()
		check.performClick()
		screen.waitForIdle()
		text("不检测需要登录的 WLAN").assertIsDisplayed()
		check.assertIsOff()
		assertEquals("network-check off\nend\n", module.asked.last { it.first == "app options set" }.second)
		// the system did not respond
		module.errors.clear()
		module.options = mapOf("network-check" to null)
		screen.runOnIdle { app.store.retry() }
		screen.waitForIdle()
		gone("网络连通性检测")
	}

	@Test
	fun `licenses`() {
		ready()
		button("设置").performClick()
		screen.waitForIdle()
		tap("开源许可")
		awaitRow("Jetpack Compose")
		screen.shoot("licenses")
		tap("Jetpack Compose")
		await("Apache License", substring = true)
		back()
		awaitRow("tokio")
		tap("tokio")
		await("Permission is hereby granted", substring = true)
		screen.shoot("license")
	}

	/** Changes the configuration of the device. The activity is not recreated if the manifest contains [what]. */
	private fun phone(what: Int, change: Configuration.() -> Unit) {
		val all = app.packageManager.getPackageInfo(app.packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_ACTIVITIES.toLong())).activities!!
		assertEquals(what, all.first { it.name == MainActivity::class.java.name }.configChanges and what)
		screen.runOnUiThread {
			val new = Configuration(screen.activity.resources.configuration).apply(change)
			Locale.setDefault(new.locales[0])
			@Suppress("DEPRECATION") screen.activity.resources.updateConfiguration(new, null)
			screen.activity.onConfigurationChanged(new)
			screen.activity.window.decorView.dispatchConfigurationChanged(new)
		}
		screen.waitForIdle()
	}

	@Test
	fun `changing the language keeps the page`() {
		apps()
		tap("微博")
		app.apps = app.apps.map { if (it.uid == 10_107) it.copy(label = "Weibo") else it }
		phone(ActivityInfo.CONFIG_LOCALE or ActivityInfo.CONFIG_LAYOUT_DIRECTION) { setLocales(LocaleList.forLanguageTags("en")) }
		text("No network access, including LAN. Apps see the device as offline.").assertIsDisplayed()
		text("Weibo").assertIsDisplayed()
	}

	@Test
	fun `theme and font changes do not recreate the activity`() {
		ready()
		button("设置").performClick()
		screen.waitForIdle()
		fun corner() = screen.onRoot().captureToImage().toPixelMap()[2, 2].luminance()
		assertTrue(corner() > .5f)
		phone(ActivityInfo.CONFIG_UI_MODE) { uiMode = Configuration.UI_MODE_NIGHT_YES or Configuration.UI_MODE_TYPE_NORMAL }
		assertTrue(corner() < .5f)
		assertTrue("behind the page", Color((screen.activity.window.decorView.background as ColorDrawable).color).luminance() < .5f)
		val height = text("语言").getUnclippedBoundsInRoot().run { bottom - top }
		phone(ActivityInfo.CONFIG_FONT_SCALE) { fontScale = 1.5f }
		assertTrue(text("语言").getUnclippedBoundsInRoot().run { bottom - top } > height)
		phone(ActivityInfo.CONFIG_FONT_WEIGHT_ADJUSTMENT) { fontWeightAdjustment = 300 }
		phone(ActivityInfo.CONFIG_DENSITY) { densityDpi = 480 }
		phone(ActivityInfo.CONFIG_ORIENTATION) { orientation = Configuration.ORIENTATION_LANDSCAPE }
		text("运行模式").assertIsDisplayed()
	}

	@Test
	fun `the summary states how apps are blocked`() {
		apps()
		tap("微博")
		text("包括局域网，应用会认为设备没有网络").assertIsDisplayed()
		screen.shoot("route-block")
		module.set("no-network" to false)
		text("包括局域网，所有连接都会被拒绝").assertIsDisplayed()
	}

	@Test
	fun `routes that affect Wi-Fi calling`() {
		apps()
		list("系统应用")
		val note = "部分运营商会根据 IP 归属地限制 WLAN 通话。无法使用时，请尝试其他出站。"
		for (next in listOf("代理", "禁止联网", "仅局域网", "默认")) {
			find(10_143)
			tap("移动网络服务")
			if (next == "仅局域网" || next == "默认") gone(note) else text(note).assertIsDisplayed()
			tap(next)
			if (screen.onAllNodesWithText("继续").fetchSemanticsNodes().isNotEmpty()) tap("继续")
		}
		find(10_143)
		tap("移动网络服务")
		text(note).assertIsDisplayed()
		screen.shoot("wifi-calling")
	}

	@Test
	fun `the list can be filtered`() {
		app.apps = app.apps.map { if (it.uid == 10_103 || it.uid == 10_130) it.copy(disabled = true) else it }
		apps()
		val before = module.routes.toMap()
		fun listed(uid: Int) = runCatching { list().performScrollToKey(uid) }.isSuccess
		fun shows(mine: Boolean, system: Boolean, disabled: Boolean, disabledSystem: Boolean) =
			assertEquals(listOf(mine, system, disabled, disabledSystem), listOf(10_101, 1_000, 10_103, 10_130).map(::listed))
		shows(mine = true, system = false, disabled = false, disabledSystem = false)
		list().performScrollToKey("sort")
		tap("用户应用")
		screen.shoot("filter")
		screen.onNode(hasText("系统应用") and hasAnyAncestor(isPopup())).performClick()
		screen.waitForIdle()
		shows(mine = false, system = true, disabled = false, disabledSystem = true)
		list("已停用的应用", "系统应用")
		shows(mine = false, system = false, disabled = true, disabledSystem = true)
		screen.onAllNodes(hasText("已停用 · 包含", substring = true)).onFirst().assertIsDisplayed()
		find(10_103)
		screen.shoot("disabled")
		tap("淘宝")
		screen.onNode(hasText("已停用") and hasAnyAncestor(isDialog())).assertIsDisplayed()
		screen.shoot("disabled-sheet")
		tap("直连")
		list("所有应用", "已停用的应用")
		shows(mine = true, system = true, disabled = true, disabledSystem = true)
		// does not change the routes, and is not saved
		assertEquals(before, module.routes.toMap())
		back()
		tap("应用")
		shows(mine = true, system = false, disabled = false, disabledSystem = false)
	}

	@Test
	fun `the filter for disabled apps requires disabled apps`() {
		apps()
		list().performScrollToKey("sort")
		tap("用户应用")
		text("系统应用").assertIsDisplayed()
		gone("已停用的应用")
	}

	@Test
	fun `an open sheet is kept after rotation`() {
		apps()
		tap("微博")
		screen.activityRule.scenario.recreate()
		screen.waitForIdle()
		text("包括局域网，应用会认为设备没有网络").assertIsDisplayed()
		tap("直连")
		assertEquals("direct", module.routes["com.example.a10107@0"])
	}

	@Test
	fun `switches are labeled for accessibility`() {
		ready()
		screen.onNode(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Switch)).assertIsOn()
		assertTrue(screen.onAllNodes(hasContentDescription("分流")).fetchSemanticsNodes().size == 1)
	}

	/** A phone in VPN mode. */
	private fun vpn() {
		app.tunnel.server = Server("203.0.113.7", "8443", FakeModule.KEY)
		tap("VPN")
		button("分流").performClick()
		screen.waitForIdle()
	}

	@Test
	fun `the VPN mode requires neither root nor the module`() {
		text("使用系统 VPN 服务，无需 root").assertIsDisplayed()
		screen.shoot("home-mode")
		vpn()
		text("运行中").assertIsDisplayed()
		screen.shoot("home-vpn")
		assertEquals(listOf("start"), app.tunnel.asked)
		assertEquals(emptyList<Any>(), module.asked)
		app.tunnel.status.value = app.tunnel.status.value.copy(run = Run.REVOKED)
		text("VPN 已断开").assertIsDisplayed()
		tap("重新连接")
		text("运行中").assertIsDisplayed()
		resolvers("192.0.2.53", private = "dns.example")
		text("系统设置了私人 DNS（Private DNS），所有应用的 DNS 查询都走默认出站").assertIsDisplayed()
		app.tunnel.status.value = Status(null, Run.OFF, guard = Guard.BLOCKING)
		text("系统已屏蔽未使用 VPN 的连接，启动后才能联网").assertIsDisplayed()
		screen.shoot("home-vpn-blocked")
	}

	@Test
	fun `the first VPN requires a permission`() {
		app.tunnel.question = Intent("consent")
		vpn()
		text("已停止").assertIsDisplayed()
		assertEquals("consent", shadowOf(screen.activity).nextStartedActivityForResult.intent.action)
		assertEquals(emptyList<String>(), app.tunnel.asked)
	}

	/** Sets the DNS configuration of the network. */
	private fun resolvers(vararg addresses: String, private: String? = null) {
		val connectivity = app.getSystemService(ConnectivityManager::class.java)
		val properties = LinkProperties().apply {
			setDnsServers(addresses.map(InetAddresses::parseNumericAddress))
			LinkProperties::class.java.getMethod("setPrivateDnsServerName", String::class.java).invoke(this, private)
		}
		screen.runOnUiThread { shadowOf(connectivity).networkCallbacks.forEach { it.onLinkPropertiesChanged(connectivity.activeNetwork!!, properties) } }
		screen.waitForIdle()
	}

	@Test
	fun `selecting the resolver for the server`() {
		tap("VPN")
		tap("手动输入")
		val fields = screen.onAllNodes(hasSetTextAction())
		fields.assertCountEquals(3)
		fields[0].performTextInput("vps.example.com")
		fields.assertCountEquals(3)
		resolvers("192.0.2.53", "2001:db8:1:2:3:4:5:6")
		screen.shoot("server-domain")
		text("192.0.2.53\n2001:db8:1:2:3:4:5:6").assertIsDisplayed()
		resolvers()
		text("当前网络未提供 DNS 服务器").assertIsDisplayed()
		resolvers("192.0.2.53", private = "dns.example")
		text("私人 DNS：dns.example").assertIsDisplayed()
		tap("自定义 DNS")
		fields.assertCountEquals(4)
		screen.shoot("server-dns")
		fields[1].performTextInput("8443")
		fields[2].performTextInput(FakeModule.KEY)
		text("保存").assertIsNotEnabled()
		fields[3].performTextInput("dns.example")
		for (bad in listOf("dns.example", "127.0.0.1", "0.0.0.0", "fe80::1", "224.0.0.1", "192.0.2.53:53", "https://dns.example", "http://dns.example/dns-query")) {
			fields[3].performTextReplacement(bad)
			tap("保存")
			text("DNS 服务器地址无效。示例：192.0.2.1、tls://dns.example、https://dns.example/dns-query").assertIsDisplayed()
		}
		gone("DNS 服务器域名解析（直连）")
		fields[3].performTextReplacement("2606:4700:4700::1111")
		tap("保存")
		assertEquals(listOf("test 2606:4700:4700::1111"), app.tunnel.asked)
		assertEquals(Server("vps.example.com", "8443", FakeModule.KEY, Resolver("2606:4700:4700::1111")), app.tunnel.server)
		tap("服务器")
		fields[3].assertTextContains("2606:4700:4700::1111")
		fields[0].performTextReplacement("203.0.113.7")
		fields.assertCountEquals(3)
		tap("保存")
		assertNull(app.tunnel.server!!.dns)
	}

	@Test
	fun `a resolver with a host name requires a bootstrap resolver`() {
		app.tunnel.server = Server("vps.example.com", "8443", FakeModule.KEY, Resolver("https://192.0.2.53/dns-query"))
		tap("VPN")
		tap("服务器")
		val fields = screen.onAllNodes(hasSetTextAction())
		fields.assertCountEquals(4)
		gone("DNS 服务器域名解析（直连）")
		fields[3].performTextReplacement("https://dns.example/dns-query")
		text("DNS 服务器域名解析（直连）").assertExists()
		screen.shoot("server-doh")
		val label = "自定义 DNS"
		screen.onAllNodesWithText(label)[1].performScrollTo().performClick()
		fields.assertCountEquals(5)
		fun save(name: String = "保存") {
			list().performScrollToKey("save")
			tap(name)
		}
		list().performScrollToKey("save")
		text("保存").assertIsNotEnabled()
		fields[4].performTextInput("tls://192.0.2.54")
		save()
		text("请输入 DNS 服务器的 IP 地址").assertIsDisplayed()
		fields[4].performTextReplacement("192.0.2.54")
		screen.shoot("server-doh-custom")
		// every error names the resolver that has failed
		for ((reason, says) in listOf(
			Reason(Cause.SILENT, true) to "无法解析 DNS 服务器的域名\n192.0.2.54 无响应",
			Reason(Cause.CERTIFICATE_EXPIRED, false) to "无法解析服务器域名\nhttps://\u2060dns.example/dns-query 的证书已过期。请检查设备时间。",
			Reason(Cause.UNRESOLVED, false) to "无法解析服务器域名",
		)) {
			app.tunnel.failure = BackendException(Problem.UNRESOLVED, reason)
			// a different server than the rejected one
			list().performScrollToIndex(0)
			fields[1].performTextReplacement("${8000 + reason.cause.ordinal}")
			save()
			text(says).assertIsDisplayed()
		}
		screen.shoot("server-doh-failed")
		app.tunnel.failure = null
		save("仍然保存")
		assertEquals(Resolver("https://dns.example/dns-query", "192.0.2.54"), app.tunnel.server!!.dns)
		app.tunnel.status.value = Status(null, Run.ON, guard = Guard.NONE, server = Health.UNRESOLVED, reason = Reason(Cause.SILENT, true))
		text("无法解析 DNS 服务器的域名").assertIsDisplayed()
		text("192.0.2.54 无响应").assertIsDisplayed()
		screen.shoot("home-unresolved")
		// unused values are not stored
		tap("查看服务器")
		fields[3].performTextReplacement("tls://192.0.2.53")
		fields.assertCountEquals(4)
		save()
		assertEquals(Resolver("tls://192.0.2.53"), app.tunnel.server!!.dns)
	}

	@Test
	fun `the remote resolver is shown and can be changed`() {
		ready()
		button("设置").performClick()
		screen.waitForIdle()
		text("1.1.1.1").assertIsDisplayed()
		tap("远程 DNS")
		text("为走代理的应用解析域名").assertIsDisplayed()
		gone("保存")
		tap("自定义 DNS")
		text("保存").assertIsNotEnabled()
		val field = screen.onNode(hasSetTextAction())
		for (bad in listOf("dns.example", "127.0.0.1", "tls://192.0.2.53")) {
			field.performTextReplacement(bad)
			tap("保存")
			text("请输入 DNS 服务器的 IP 地址").assertIsDisplayed()
		}
		field.performTextReplacement(" 192.0.2.53 ")
		screen.shoot("remote-dns")
		tap("保存")
		assertEquals("proxy-dns 192.0.2.53\nend\n", module.asked.last { it.first == "app options set" }.second)
		text("192.0.2.53").assertIsDisplayed()
		// kept when the mode is changed
		tap("运行模式")
		tap("VPN")
		assertEquals("192.0.2.53", app.tunnel.remoteDns)
		text("192.0.2.53").assertIsDisplayed()
		screen.shoot("settings-vpn-dns")
		tap("远程 DNS")
		tap("默认")
		assertEquals("1.1.1.1", app.tunnel.remoteDns)
		// if the module rejects it, the previous value remains
		tap("运行模式")
		tap("BPF")
		text("1.1.1.1").assertIsDisplayed()
		assertEquals("1.1.1.1", module.remoteDns)
		module.errors["app options set"] = "custom"
		tap("远程 DNS")
		tap("自定义 DNS")
		field.performTextReplacement("192.0.2.53")
		tap("保存")
		text("1.1.1.1").assertIsDisplayed()
	}

	@Test
	fun `changing the mode keeps the settings without interruption`() {
		ready()
		button("设置").performClick()
		screen.waitForIdle()
		gone("始终开启的 VPN")
		tap("运行模式")
		screen.shoot("modes")
		module.asked.clear()
		tap("VPN")
		assertEquals(listOf("start"), app.tunnel.asked)
		assertEquals(listOf("app packages", "app stop"), module.asked.map { it.first }.take(2))
		assertEquals("sg.example.net", app.tunnel.server!!.host)
		assertEquals(FakeModule.KEY, app.tunnel.server!!.key)
		assertEquals(module.routes.size, app.tunnel.routes.apps.size)
		assertEquals(module.packages, app.tunnel.learned)
		text("未开启").assertIsDisplayed()
		gone("网络连通性检测")
		screen.shoot("settings-vpn")
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.BLOCKING)
		text("已开启，屏蔽未使用 VPN 的连接").assertIsDisplayed()
		screen.shoot("settings-vpn-blocking")
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.ALWAYS_ON)
		text("已开启，允许未使用 VPN 的连接").assertIsDisplayed()
		tap("运行模式")
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.NONE)
		screen.waitForIdle()
		module.asked.clear()
		tap("BPF")
		val order = module.asked.map { it.first }
		assertTrue("app start" in order && order.indexOf("app server set") < order.indexOf("app start"))
		assertEquals("stop", app.tunnel.asked.last())
		gone("始终开启的 VPN")
	}

	@Test
	fun `proxied apps can be allowed to access the LAN`() {
		apps()
		val switch = screen.onNode(hasText("允许访问局域网") and isToggleable())
		fun open() {
			find(10_106)
			tap("微博")
		}
		open()
		switch.assertDoesNotExist()
		tap("默认")
		open()
		screen.onNode(hasText("代理") and hasText("无法访问局域网")).assertIsDisplayed()
		switch.assertIsOff().performClick()
		screen.waitForIdle()
		switch.assertIsOn()
		screen.onNode(hasText("代理") and hasText("可以访问局域网")).assertIsDisplayed()
		screen.shoot("route-lan")
		assertEquals(listOf("com.example.a10107@0"), module.lan)
		// not in effect, but kept
		tap("禁止联网")
		assertEquals(listOf("com.example.a10107@0"), module.lan)
		open()
		switch.assertDoesNotExist()
		tap("默认")
		module.errors["app routes set"] = "other"
		open()
		switch.performClick()
		screen.waitForIdle()
		switch.assertIsOn()
		module.errors.clear()
		switch.performClick()
		screen.waitForIdle()
		switch.assertIsOff()
		assertEquals(emptyList<String>(), module.lan)
	}

	@Test
	fun `access to the LAN is kept for the BPF mode`() {
		module.lan = listOf("com.example.a10110@0")
		ready()
		button("设置").performClick()
		tap("运行模式")
		tap("VPN")
		back()
		tap("应用")
		gone("仅局域网")
		head("禁止联网").assert(hasText("2 个应用"))
		tap("美团")
		gone("仅局域网")
		screen.onNode(hasText("禁止联网") and hasAnyAncestor(isDialog())).assertIsSelected().performClick()
		screen.waitForIdle()
		find(10_109)
		tap("GitHub")
		screen.onNode(hasText("代理") and hasText("无法访问局域网")).assertIsDisplayed()
		gone("允许访问局域网")
		tap("代理")
		back()
		button("设置").performClick()
		tap("运行模式")
		tap("BPF")
		assertEquals("lan-only", module.routes["com.example.a10108@0"])
		assertEquals(listOf("com.example.a10110@0"), module.lan)
	}

	@Test
	fun `the default route is kept for the BPF mode`() {
		module.default = "lan-only"
		ready()
		button("设置").performClick()
		tap("运行模式")
		tap("VPN")
		back()
		text("默认：禁止联网").assertIsDisplayed()
		tap("应用")
		tap("默认出站")
		text("无法访问局域网").assertIsDisplayed()
		gone("仅局域网")
		screen.onNode(hasText("禁止联网") and hasAnyAncestor(isDialog())).assertIsSelected().performClick()
		screen.waitForIdle()
		gone("继续")
		back()
		button("设置").performClick()
		tap("运行模式")
		tap("BPF")
		assertEquals("lan-only", module.default)
	}

	@Test
	fun `switching to the VPN after root access was lost`() {
		ready("off")
		val routes = app.store.routes
		app.tunnel.learned = module.packages.take(1)
		module.exit = 127
		button("设置").performClick()
		tap("运行模式")
		tap("VPN")
		screen.waitForIdle()
		assertEquals(Mode.VPN, app.store.mode)
		assertEquals(routes, app.tunnel.routes)
		// Apps that were only known to the VPN are not lost.
		assertEquals(module.packages.take(1), app.tunnel.learned)
	}

	@Test
	fun `an always-on VPN runs until the user disables it`() {
		vpn()
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.BLOCKING)
		button("设置").performClick()
		tap("运行模式")
		fun last() = module.asked.last { it.first == "app start" || it.first == "app stop" }.first
		fun opened() = generateSequence { shadowOf(app).nextStartedActivity }.map { it.action }.filter { it == Settings.ACTION_VPN_SETTINGS }.count()
		opened()
		tap("BPF")
		text("请在系统设置中关闭“始终开启的 VPN”，关闭后自动完成切换").assertIsDisplayed()
		screen.shoot("leave-vpn")
		// Everything that takes time is complete before the dialog appears.
		assertEquals("app start", last())
		tap("取消")
		gone("切换到 BPF 模式")
		gone("请先在系统设置中关闭“始终开启的 VPN”")
		assertEquals("app stop", last())
		assertEquals(0, opened())
		// Return without changing the setting.
		tap("BPF")
		tap("打开设置")
		assertEquals(1, opened())
		text("正在切换…").assertIsDisplayed()
		// Until then, direct connections of the VPN originate from this app.
		assertEquals("direct", module.routes["io.github.aliothlab.approuting@0"])
		screen.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
		screen.waitForIdle()
		screen.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
		screen.waitForIdle()
		text("请先在系统设置中关闭“始终开启的 VPN”").assertIsDisplayed()
		assertEquals("app stop", last())
		assertEquals(listOf("start"), app.tunnel.asked)
		// The system stops the VPN when always-on is disabled, before the user returns.
		tap("BPF")
		tap("打开设置")
		assertEquals("app start", last())
		app.tunnel.status.value = Status(null, Run.REVOKED, guard = Guard.NONE)
		screen.waitForIdle()
		gone("始终开启的 VPN")
		assertEquals("app start", last())
		assertEquals(Mode.BPF, app.store.mode)
		assertNull(module.routes["io.github.aliothlab.approuting@0"])
		back()
		text("运行中").assertIsDisplayed()
	}

	@Test
	fun `a failed change of the mode keeps the current one`() {
		vpn()
		button("设置").performClick()
		tap("运行模式")
		module.exit = 127
		val works = module.installs
		module.installs = { false }
		tap("BPF")
		text("模块安装失败").assertIsDisplayed()
		assertEquals(listOf("start"), app.tunnel.asked)
		// Installed, but requires a reboot.
		module.installs = { works().also { module.set("run" to "down", "module" to "restart") } }
		tap("BPF")
		text("模块已安装，重启设备后可切换到 BPF 模式").assertIsDisplayed()
		assertEquals(listOf("start"), app.tunnel.asked)
		assertEquals(0, asked("app server set"))
		module.set("run" to "off", "module" to "ok")
		module.errors["app start"] = "kernel"
		tap("BPF")
		text("内核不支持 BPF 模式").assertIsDisplayed()
		// A start that has timed out must be cancelled, as it could still succeed later.
		assertEquals("app stop", module.asked.last { it.first == "app start" || it.first == "app stop" }.first)
		assertEquals(listOf("start"), app.tunnel.asked)
	}

	@Test
	fun `the VPN mode only shows supported options`() {
		vpn()
		tap("应用")
		gone("微信 (999)")
		tap("微博")
		gone("仅局域网")
		text("包括局域网，所有连接都会被拒绝").assertIsDisplayed()
		screen.shoot("route-vpn")
		text("不使用代理，可以访问局域网").assertIsDisplayed()
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.BLOCKING, denial = Denial.BLOCKED)
		text("不使用代理，由“分流”转发，不支持局域网和 ping").assertIsDisplayed()
		text("包括局域网，由系统阻止").assertIsDisplayed()
		screen.shoot("route-vpn-blocking")
		tap("默认")
		// the system does not block root
		tap("默认出站")
		text("包括局域网，所有连接都会被拒绝").assertIsDisplayed()
		tap("代理")
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.NONE, denial = Denial.REJECTED)
		tap("微博")
		tap("直连")
		back()
		app.tunnel.lines = listOf(FakeModule.HELLO, """{"t":"refused","id":1,"ts":1798460000,"last":1798460000,"count":1,"proto":"tcp","dst":"203.0.113.9","dport":443,"uid":-1,"for_uid":null,"process":null,"out":2,"rule":null,"gen":1,"name":null}""", FakeModule.NOW)
		tap("连接")
		await("未知应用")
		text("直连的应用不经过 VPN，这里没有记录").assertIsDisplayed()
		screen.shoot("connections-vpn")
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.BLOCKING)
		gone("直连的应用不经过 VPN，这里没有记录")
		tap("未知应用")
		text("系统无法确定连接属于哪个应用，因此拒绝").assertIsDisplayed()
		screen.shoot("connections-unknown")
		tap("203.0.113.9")
		text("系统无法确定连接属于哪个应用，因此拒绝").assertIsDisplayed()
	}

	@Test
	fun `connections blocked despite their route show the reason`() {
		vpn()
		fun refused(id: Int, dst: String, port: Int, proto: String, uid: Int, out: Int, why: String) =
			"""{"t":"refused","id":$id,"ts":1798460000,"last":1798460000,"count":1,"proto":"$proto","dst":"$dst","dport":$port,"uid":$uid,"for_uid":null,"process":null,"out":$out,"rule":${if (uid < 0) null else 1},"gen":1,"name":null,"why":"$why"}"""
		app.tunnel.lines = listOf(
			FakeModule.HELLO, refused(1, "239.255.255.250", 1900, "udp", 10_106, 1, "link"), refused(2, "192.168.1.9", 80, "tcp", 10_106, 0, "lan"),
			refused(3, "203.0.113.8", 443, "tcp", 10_106, 1, "full"), refused(4, "203.0.113.9", 0, "icmp", -1, 2, "protocol"), FakeModule.NOW,
		)
		tap("连接")
		await("微博")
		tap("微博")
		for ((host, why) in listOf(
			"239.255.255.250" to "组播、广播和链路本地地址无法通过代理访问", "192.168.1.9" to "此应用无法排除在 VPN 之外，因此不能访问局域网", "203.0.113.8" to "同时连接数已达上限",
		)) {
			tap(host)
			screen.onNodeWithText(why, substring = true).assertIsDisplayed()
			screen.shoot("rejected-${host.substringAfterLast('.')}")
			back()
		}
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.BLOCKING)
		tap("192.168.1.9")
		screen.onNodeWithText("系统屏蔽未使用 VPN 的连接时，直连的应用无法访问局域网", substring = true).assertIsDisplayed()
		back()
		back()
		tap("未知应用")
		tap("203.0.113.9")
		text("VPN 模式只支持 TCP 和 UDP").assertIsDisplayed()
		// ICMP has no port
		assertEquals(2, screen.onAllNodesWithText("203.0.113.9").fetchSemanticsNodes().size)
	}

	/** Responds to a permission request of the app. */
	private fun answer(permission: String, yes: Boolean) = screen.activityRule.scenario.onActivity {
		val asked = shadowOf(it).lastRequestedPermission
		assertEquals(listOf(permission), asked.requestedPermissions.toList())
		if (yes) shadowOf(app).grantPermissions(permission)
		ReflectionHelpers.setField(Activity::class.java, it, "mHasCurrentPermissionsRequest", false)
		it.onRequestPermissionsResult(asked.requestCode, asked.requestedPermissions, intArrayOf(if (yes) 0 else -1), 0)
	}.also { screen.waitForIdle() }

	@Test
	fun `a server in the local network requires a permission`() {
		app.tunnel.failure = BackendException(Problem.LOCAL)
		vpn()
		app.tunnel.status.value = app.tunnel.status.value.copy(server = Health.LOCAL)
		text("服务器在局域网内，需要“附近的设备”权限才能连接").assertIsDisplayed()
		screen.shoot("server-local")
		tap("授权")
		answer(Manifest.permission.ACCESS_LOCAL_NETWORK, false)
		// Also when a server is added.
		tap("服务器")
		screen.onNode(hasSetTextAction() and hasText("服务器地址")).performTextReplacement("192.168.1.2")
		tap("保存")
		answer(Manifest.permission.ACCESS_LOCAL_NETWORK, false)
		text("服务器在局域网内，需要“附近的设备”权限才能连接").assertIsDisplayed()
		text("仍然保存").assertIsDisplayed()
		screen.shoot("server-local-form")
		screen.onNode(hasSetTextAction() and hasText("服务器地址")).performTextReplacement("192.168.1.3")
		app.tunnel.asked.clear()
		tap("保存")
		app.tunnel.failure = null
		answer(Manifest.permission.ACCESS_LOCAL_NETWORK, true)
		assertEquals(listOf("test", "test"), app.tunnel.asked)
		assertEquals("192.168.1.3", app.tunnel.server!!.host)
	}

	/** A phone that requires a permission for the list of apps. */
	@Suppress("DEPRECATION")
	private fun hyperos() = shadowOf(app.packageManager).addPermissionInfo(PermissionInfo().apply {
		name = AppList.PERMISSION
		packageName = "com.lbe.security.miui"
		protectionLevel = PermissionInfo.PROTECTION_DANGEROUS
	})

	@Test
	fun `the VPN mode requires the permission for the app list`() {
		hyperos()
		fun answer(yes: Boolean) = answer(AppList.PERMISSION, yes)
		// Requested when the mode is selected.
		app.tunnel.server = Server("203.0.113.7", "8443", FakeModule.KEY)
		tap("VPN")
		SystemClock.setCurrentTimeMillis(SystemClock.uptimeMillis() + 2_000)
		answer(false)
		fun opened() = generateSequence { shadowOf(app).nextStartedActivity }.map { it.action }.filter { it != "android.content.pm.action.REQUEST_PERMISSIONS" }.toList()
		assertEquals(emptyList<String>(), opened())
		text("无法读取应用列表").assertIsDisplayed()
		screen.shoot("list-denied-home")
		app.tunnel.lines = listOf(FakeModule.HELLO, """{"t":"begin","id":1,"ts":1798460000,"proto":"tcp","dst":"203.0.113.9","dport":443,"uid":10338,"for_uid":null,"process":null,"out":1,"rule":2,"gen":1,"name":null}""", FakeModule.NOW)
		tap("连接")
		await("未知应用（UID 10338）")
		back()
		tap("应用")
		text("系统未授予“获取应用列表”权限。未显示的应用无法设置出站。").assertIsDisplayed()
		screen.shoot("list-denied")
		// If permanently denied, the system responds immediately without a dialog.
		tap("授权")
		answer(false)
		assertEquals(listOf(Settings.ACTION_APPLICATION_DETAILS_SETTINGS), opened())
		tap("授权")
		answer(true)
		screen.waitUntil(10_000) { screen.onAllNodesWithText("无法读取应用列表").fetchSemanticsNodes().isEmpty() }
	}

	@Test
	fun `the module lists apps without a permission`() {
		hyperos()
		apps()
		gone("无法读取应用列表")
		screen.activityRule.scenario.onActivity { assertNull(shadowOf(it).lastRequestedPermission) }
	}
}
