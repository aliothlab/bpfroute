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
import io.github.aliothlab.approuting.core.Cause
import io.github.aliothlab.approuting.core.Guard
import io.github.aliothlab.approuting.core.Health
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.Reason
import io.github.aliothlab.approuting.core.Resolver
import io.github.aliothlab.approuting.core.Run
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.core.Setting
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
import kotlinx.coroutines.launch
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

	/** Whatever lies over the page comes first. */
	private fun text(s: String): SemanticsNodeInteraction {
		val over = hasText(s) and hasAnyAncestor(isDialog())
		return if (screen.onAllNodes(over).fetchSemanticsNodes().isNotEmpty()) screen.onNode(over) else screen.onNodeWithText(s)
	}
	private fun tap(s: String) = text(s).performClick().also { screen.waitForIdle() }
	private fun button(name: String) = screen.onNodeWithContentDescription(name)
	private fun back() = screen.activityRule.scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }.also { screen.waitForIdle() }
	private fun list() = screen.onNode(hasScrollToKeyAction())
	/** Scrolls to an app, which is then not below the heading that stands still. */
	private fun find(uid: Int) = list().run { performScrollToIndex(fetchSemanticsNode().config[SemanticsProperties.IndexForKey](uid) - 1) }
	private fun gone(s: String) = screen.onAllNodesWithText(s).assertCountEquals(0)
	private fun asked(what: String) = module.asked.count { it.first == what }

	/** A phone that already has a server and some routes. */
	private fun ready(run: String = "on") {
		app.sample(run)
		tap("BPF")
	}

	@Test
	fun `root is not asked for until a mode is chosen`() {
		text("选择运行模式").assertIsDisplayed()
		button("分流").assertIsNotEnabled()
		assertEquals(emptyList<Any>(), module.asked)
	}

	@Test
	fun `each problem is explained where the mode is chosen`() {
		for ((exit, code, says) in listOf(
			Triple(Module.NO_ROOT, null, "未获得 root 权限。请在 KernelSU 中授权，然后重试。"),
			Triple(127, "kernelsu", "需要 KernelSU 3.3.2 或更高版本"),
			Triple(127, "late-load", "KernelSU 必须随系统启动加载，不支持延迟加载模式"),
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
	fun `a server is added by hand`() {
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
		// Nothing was set or turned on by itself.
		assertEquals(0, asked("app routes set") + asked("app start"))
		button("分流").performClick()
		screen.waitForIdle()
		text("运行中").assertIsDisplayed()
		button("分流").performClick()
		screen.waitForIdle()
		text("已停止").assertIsDisplayed()
	}

	@Test
	fun `routes can be set before there is a server`() {
		tap("BPF")
		screen.shoot("home-server")
		gone("连接")
		text("应用").performScrollTo()
		tap("应用")
		tap("微博")
		tap("直连")
		assertEquals(mapOf("com.example.a10107@0" to "direct"), module.routes.toMap())
		screen.onAllNodesWithText("直连").onFirst().performClick()
		screen.waitForIdle()
		assertEquals("direct", module.default)
		back()
		text("添加服务器").assertIsDisplayed()
	}

	@Test
	fun `a server that does not answer can still be saved`() {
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
	fun `without a network the server is saved untested`() {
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
	fun `an existing server is taken over`() {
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
	fun `every state shows on the home page`() {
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
	fun `revoked root access is reported and recovers`() {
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
	fun `the first installation, up to the restart`() {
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
	fun `an update shows while it takes, and what is wrong with it is said when the user asks`() {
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
	fun `what the user did in KernelSU can be taken back`() {
		ready()
		module.set("module" to "disabled")
		screen.waitForIdle()
		tap("恢复")
		text("运行中").assertIsDisplayed()
		gone("恢复")
		// removed, and the phone has restarted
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

	@Test
	fun `the route of an app changes`() {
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
	fun `a refused change is taken back`() {
		apps()
		module.errors["app routes set"] = "syntax"
		tap("微博")
		tap("默认")
		text("保存失败").assertIsDisplayed()
		assertEquals("block", module.routes["com.example.a10107@0"])
		text("拒绝").assertIsDisplayed()
	}

	@Test
	fun `taking the network from what calls need is confirmed`() {
		apps()
		find(10_207)
		tap("通话服务")
		text("com.qti.xdivert").assertIsDisplayed()
		screen.shoot("route-shared")
		tap("默认")
		assertFalse("com.qti.phone@0" in module.routes)
		tap("通话服务")
		tap("拒绝")
		text("更改“通话服务”的出站？").assertIsDisplayed()
		text("通话、短信和 WLAN 通话可能无法使用。").assertIsDisplayed()
		screen.shoot("confirm")
		tap("取消")
		assertFalse("com.qti.phone@0" in module.routes)
		tap("通话服务")
		tap("拒绝")
		tap("继续")
		assertEquals("block", module.routes["com.qti.phone@0"])
	}

	@Test
	fun `the core of the system is set like any other app`() {
		apps()
		button("更多选项").performClick()
		screen.waitForIdle()
		screen.shoot("menu")
		tap("显示系统应用")
		button("更多选项").performClick()
		screen.waitForIdle()
		tap("隐藏系统应用")
		assertTrue(runCatching { list().performScrollToKey(1_000) }.isFailure)
		button("更多选项").performClick()
		screen.waitForIdle()
		tap("显示系统应用")
		find(1_000)
		tap("Android 系统")
		text("默认").assertIsSelected()
		tap("还有 4 个应用")
		text("com.android.core11").performScrollTo().assertIsDisplayed()
		screen.shoot("route-core")
		text("直连").performScrollTo()
		tap("直连")
		assertEquals("direct", module.routes["com.android.core0@0"])
		find(1_000)
		tap("Android 系统")
		text("拒绝").performScrollTo()
		tap("拒绝")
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
		// Also one that is hidden otherwise.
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
	fun `a changed row goes to its new group, and back`() {
		apps()
		for (group in listOf("仅局域网", "直连")) assertTrue(top("拒绝") < screen.onAllNodesWithText(group).onLast().getUnclippedBoundsInRoot().top)
		assertTrue(top("微博") < top("仅局域网"))
		tap("微博")
		tap("仅局域网")
		text("“微博”已改为仅局域网").assertIsDisplayed()
		gone("拒绝")
		assertTrue(top("仅局域网") < top("美团") && top("美团") < top("微博"))
		tap("撤销")
		assertTrue(top("拒绝") < top("微博") && top("微博") < top("仅局域网"))
		// Set to what the default is already: a group of its own.
		tap("微博")
		screen.onAllNodes(hasText("代理") and hasAnyAncestor(isDialog())).onLast().performClick()
		screen.waitForIdle()
		list().performScrollToKey("section PROXY")
		text("微博").assertIsDisplayed()
		list().performScrollToKey("section default")
		text("默认（代理）").assertIsDisplayed()
		screen.shoot("apps-groups")
	}

	/** The heading of a group, and where its lower edge is. The one that stands still is the last. */
	private fun head(name: String) = screen.onAllNodes(hasText(name) and hasText("个应用", substring = true)).onLast()
	private fun SemanticsNodeInteraction.bottom() = getUnclippedBoundsInRoot().bottom

	@Test
	fun `the heading of a group stays in sight until the next one pushes it away`() {
		apps()
		head("拒绝").assert(hasText("1 个应用"))
		list().performScrollToKey(10_104)
		val still = head("直连").getUnclippedBoundsInRoot()
		screen.shoot("apps-heading")
		list().performScrollToKey(10_105)
		assertEquals(still, head("直连").getUnclippedBoundsInRoot())
		// The next one comes from below and takes its place.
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
	fun `a group can be folded away, and that is remembered`() {
		apps()
		list().performScrollToKey(10_104)
		val still = head("直连").getUnclippedBoundsInRoot().top
		head("直连").performClick()
		screen.waitForIdle()
		// The next group follows at once, and the heading does not move.
		assertEquals(still, head("直连").getUnclippedBoundsInRoot().top)
		gone("淘宝")
		assertTrue(head("默认（代理）").getUnclippedBoundsInRoot().top - head("直连").bottom() < 8.dp)
		screen.shoot("apps-folded")
		// What cannot be seen is not selected.
		button("更多选项").performClick()
		screen.waitForIdle()
		tap("选择多个应用")
		tap("全选")
		tap("更改出站")
		screen.onAllNodes(hasText("仅局域网") and hasAnyAncestor(isDialog())).onLast().performClick()
		screen.waitForIdle()
		assertEquals("direct", module.routes["com.example.a10104@0"])
		tap("撤销")
		// A search looks into every group.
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
	fun `the rows below stay where they are when one leaves`() {
		apps()
		for (first in listOf("section DIRECT", 10_103)) {
			list().performScrollToKey(first)
			val before = top("网易云音乐")
			// Its upper part is below the heading that stands still.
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
	fun `every order can be turned round, and is remembered`() {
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
	fun `a system app that is put back to the default stays`() {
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
	fun `what earlier versions set by themselves is taken back once`() {
		module.server("sg.example.net")
		app.sample("off")
		app.getSharedPreferences("app", 0).edit().putBoolean("bpf", true).commit()
		val store = { Store(app, app.backends(), CoroutineScope(Dispatchers.Unconfined), app.catalog(), app::kind) }
		fun sync(): Store = runBlocking { store().also { it.sync() } }
		module.errors["app routes set"] = "syntax"
		sync()
		module.errors.clear()
		assertEquals(R.string.status_off, sync().home.title)
		assertEquals(setOf("com.example.a10101@0", "com.example.a10107@0", "com.example.a10108@0"), module.routes.keys.filter { it in setOf("com.qti.phone@0", "com.qualcomm.qti.cne@0", "com.android.captiveportallogin@0", "com.example.a10101@0", "com.example.a10107@0", "com.example.a10108@0") }.toSet())
		module.routes["com.qti.phone@0"] = "direct"
		sync()
		assertEquals("direct", module.routes["com.qti.phone@0"])
	}

	@Test
	fun `the first page waits for what it shows`() {
		app.sample("off")
		app.getSharedPreferences("app", 0).edit().putBoolean("bpf", true).putBoolean("used", true).commit()
		val store = Store(app, app.backends(), CoroutineScope(Dispatchers.Unconfined), app.catalog(), app::kind)
		assertFalse(store.ready)
		runBlocking { store.sync() }
		assertFalse(store.ready)
		runBlocking { store.loadApps() }
		assertTrue(store.ready)
	}

	@Test
	fun `rules that somebody wrote are named as what is in the way`() {
		apps()
		module.errors["app routes set"] = "custom"
		tap("微博")
		tap("直连")
		text("bpfroute.conf 中有域名或 IP 规则，App 无法修改。请按模块的 README 调整，然后重试。").assertIsDisplayed()
	}

	@Test
	fun `an icon never stays when another app takes its place`() {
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
	fun `searching`() {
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
		gone("显示系统应用")
		// What is hidden is not found, but that it is there is said.
		field.performTextReplacement("soundpicker")
		text("没有与“soundpicker”匹配的应用").assertIsDisplayed()
		gone("下载管理器")
		screen.shoot("search-hidden")
		tap("显示系统应用")
		text("下载管理器").assertIsDisplayed()
		gone("没有与“soundpicker”匹配的应用")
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
		assertEquals("block", module.routes["com.example.a10107@0"])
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
	fun `the default route changes`() {
		apps()
		screen.onAllNodesWithText("直连").onFirst().performClick()
		screen.waitForIdle()
		assertEquals("direct", module.default)
		text("默认出站已改为直连").assertIsDisplayed()
		tap("撤销")
		assertEquals("proxy", module.default)
	}

	@Test
	fun `what was changed is said for ten seconds`() {
		apps()
		screen.mainClock.autoAdvance = false
		screen.onAllNodesWithText("直连").onFirst().performClick()
		screen.mainClock.advanceTimeBy(9_000)
		text("撤销").assertIsDisplayed()
		screen.mainClock.advanceTimeBy(3_000)
		gone("撤销")
		assertEquals("direct", module.default)
	}

	@Test
	fun `what was changed can be swiped away to either side`() {
		apps()
		for ((route, swipe) in listOf<Pair<String, TouchInjectionScope.() -> Unit>>("直连" to { swipeRight() }, "代理" to { swipeLeft() })) {
			screen.onAllNodesWithText(route).onFirst().performClick()
			screen.waitForIdle()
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
	}

	@Test
	fun `network activity, down to the rule`() {
		activity()
		text("已卸载的应用（UID 10999）").assertIsDisplayed()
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
	fun `each record keeps the outbound it had`() {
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
	fun `what one app does for another is told on both pages`() {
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
	fun `apps that share a uid are told apart by their process`() {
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
	fun `what is refused again and again is one line with a count`() {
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
		text("暂无连接").assertIsDisplayed()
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
	fun `the server page causes no traffic while routing is off`() {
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
	fun `what the module lets one turn on and off`() {
		ready()
		button("设置").performClick()
		screen.waitForIdle()
		val (lan, check) = listOf("绕过局域网", "网络连通性检测").map { screen.onNode(hasText(it) and isToggleable()) }
		lan.assertIsOff()
		check.assertIsOn()
		screen.shoot("settings-bpf")
		lan.performClick()
		screen.waitForIdle()
		lan.assertIsOn()
		assertEquals("lan on\nend\n", module.asked.last { it.first == "app options set" }.second)
		module.errors["app options set"] = "other"
		check.performClick()
		screen.waitForIdle()
		check.assertIsOn()
		text("保存失败").assertIsDisplayed()
		// the system did not answer
		module.errors.clear()
		module.options = mapOf("lan" to true, "network-check" to null)
		screen.runOnIdle { app.store.retry() }
		screen.waitForIdle()
		lan.assertIsOn()
		gone("网络连通性检测")
	}

	@Test
	fun `licenses`() {
		ready()
		button("设置").performClick()
		screen.waitForIdle()
		tap("开源许可")
		screen.shoot("licenses")
		list().performScrollToKey("Jetpack Compose")
		tap("Jetpack Compose")
		screen.waitUntil { screen.onAllNodesWithText("Apache License", substring = true).fetchSemanticsNodes().isNotEmpty() }
		back()
		list().performScrollToKey("tokio")
		tap("tokio")
		screen.waitUntil { screen.onAllNodesWithText("Permission is hereby granted", substring = true).fetchSemanticsNodes().isNotEmpty() }
		screen.shoot("license")
	}

	/** The system changes something about the phone, and does not build the screen anew if the manifest has [what]. */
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
	fun `another language changes the words where they stand`() {
		apps()
		tap("微博")
		app.apps = app.apps.map { if (it.uid == 10_107) it.copy(label = "Weibo") else it }
		phone(ActivityInfo.CONFIG_LOCALE or ActivityInfo.CONFIG_LAYOUT_DIRECTION) { setLocales(LocaleList.forLanguageTags("en")) }
		text("No network access, including LAN").assertIsDisplayed()
		text("Weibo").assertIsDisplayed()
	}

	@Test
	fun `dark, large and bold do not build the screen anew`() {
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
	fun `what a route may do to Wi-Fi calling`() {
		apps()
		button("更多选项").performClick()
		tap("显示系统应用")
		val note = "部分运营商会根据 IP 归属地限制 WLAN 通话。无法使用时，请尝试其他出站。"
		for (next in listOf("代理", "拒绝", "仅局域网", "默认")) {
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
	fun `an app that is turned off is hidden, and marked when it is not`() {
		app.apps = app.apps.map { if (it.uid == 10_103 || it.uid == 10_130) it.copy(disabled = true) else it }
		app.module.packages += Installed("com.example.new", 10_500, null)
		apps()
		fun listed(uid: Int) = runCatching { find(uid) }.isSuccess
		fun menu(item: String) {
			button("更多选项").performClick()
			tap(item)
		}
		assertFalse(listed(10_103) || listed(10_130))
		// It was not chosen as a system app either.
		menu("显示系统应用")
		assertTrue(listed(1_000))
		assertFalse(listed(10_130))
		menu("隐藏系统应用")
		button("更多选项").performClick()
		screen.waitForIdle()
		screen.shoot("menu-disabled")
		tap("显示已停用的应用")
		assertFalse(listed(1_000))
		assertTrue(listed(10_130))
		screen.onAllNodes(hasText("已停用 · 包含", substring = true)).onFirst().assertIsDisplayed()
		find(10_103)
		screen.shoot("disabled")
		text("已停用").assertIsDisplayed()
		tap("淘宝")
		text("已停用").assertIsDisplayed()
		screen.shoot("disabled-sheet")
		tap("直连")
		menu("隐藏已停用的应用")
		assertFalse(listed(10_103))
		// A search says that there is one.
		val field = screen.onNode(hasSetTextAction())
		field.performTextReplacement("淘宝")
		text("没有与“淘宝”匹配的应用").assertIsDisplayed()
		gone("显示系统应用")
		tap("显示已停用的应用")
		text("已停用").assertIsDisplayed()
	}

	@Test
	fun `an open sheet survives rotation`() {
		apps()
		tap("微博")
		screen.activityRule.scenario.recreate()
		screen.waitForIdle()
		text("禁止联网，包括局域网").assertIsDisplayed()
		tap("直连")
		assertEquals("direct", module.routes["com.example.a10107@0"])
	}

	@Test
	fun `switches say what they are`() {
		ready()
		screen.onNode(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Switch)).assertIsOn()
		assertTrue(screen.onAllNodes(hasContentDescription("分流")).fetchSemanticsNodes().size == 1)
	}

	/** A phone that runs as a VPN. */
	private fun vpn() {
		app.tunnel.server = Server("203.0.113.7", "8443", FakeModule.KEY)
		tap("VPN")
		button("分流").performClick()
		screen.waitForIdle()
	}

	@Test
	fun `a VPN needs neither root nor the module`() {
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
	fun `the system asks before the first VPN`() {
		app.tunnel.question = Intent("consent")
		vpn()
		text("已停止").assertIsDisplayed()
		assertEquals("consent", shadowOf(screen.activity).nextStartedActivityForResult.intent.action)
		assertEquals(emptyList<String>(), app.tunnel.asked)
	}

	/** What the network tells the phone. */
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
	fun `the user chooses who knows the server`() {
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
	fun `a resolver with a name needs another one`() {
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
		// each step says which one failed, and at whom
		for ((reason, says) in listOf(
			Reason(Cause.SILENT, true) to "无法解析 DNS 服务器的域名\n192.0.2.54 无响应",
			Reason(Cause.CERTIFICATE_EXPIRED, false) to "无法解析服务器域名\nhttps://\u2060dns.example/dns-query 的证书已过期。请检查设备时间。",
			Reason(Cause.UNRESOLVED, false) to "无法解析服务器域名",
		)) {
			app.tunnel.reason = reason
			// another server than the one that was refused
			list().performScrollToIndex(0)
			fields[1].performTextReplacement("${8000 + reason.cause.ordinal}")
			save()
			text(says).assertIsDisplayed()
		}
		screen.shoot("server-doh-failed")
		app.tunnel.reason = null
		save("仍然保存")
		assertEquals(Resolver("https://dns.example/dns-query", "192.0.2.54"), app.tunnel.server!!.dns)
		app.tunnel.status.value = Status(null, Run.ON, server = Health.UNRESOLVED, reason = Reason(Cause.SILENT, true))
		text("无法解析 DNS 服务器的域名").assertIsDisplayed()
		text("192.0.2.54 无响应").assertIsDisplayed()
		screen.shoot("home-unresolved")
		// what is not needed any more is not kept
		tap("查看服务器")
		fields[3].performTextReplacement("tls://192.0.2.53")
		fields.assertCountEquals(4)
		save()
		assertEquals(Resolver("tls://192.0.2.53"), app.tunnel.server!!.dns)
	}

	@Test
	fun `who answers behind the proxy is shown and can be changed`() {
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
		// it comes along
		tap("运行模式")
		tap("VPN")
		assertEquals("192.0.2.53", app.tunnel.remoteDns)
		text("192.0.2.53").assertIsDisplayed()
		screen.shoot("settings-vpn-dns")
		tap("远程 DNS")
		tap("默认")
		assertEquals("1.1.1.1", app.tunnel.remoteDns)
		// the module keeps what it has if it refuses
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
	fun `the mode changes without a gap, and everything comes along`() {
		ready()
		button("设置").performClick()
		screen.waitForIdle()
		gone("始终开启的 VPN")
		tap("绕过局域网")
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
		assertTrue(app.tunnel.bypass)
		val lan = screen.onNode(hasText("绕过局域网") and isToggleable())
		lan.assertIsOn()
		text("访问局域网时不走代理").assertIsDisplayed()
		gone("网络连通性检测")
		screen.shoot("settings-vpn")
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.BLOCKING)
		text("系统屏蔽未使用 VPN 的连接时，无法访问局域网").assertIsDisplayed()
		screen.shoot("settings-vpn-blocking")
		lan.performClick()
		screen.waitForIdle()
		assertFalse(app.tunnel.bypass)
		text("访问局域网时不走代理").assertIsDisplayed()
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
		assertEquals("lan off\nend\n", module.asked.last { it.first == "app options set" }.second)
		gone("始终开启的 VPN")
	}

	@Test
	fun `a phone without root any more can still change to the VPN`() {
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
		// What the VPN knew of apps that it does not see is not forgotten.
		assertEquals(module.packages.take(1), app.tunnel.learned)
	}

	@Test
	fun `a VPN that is always on goes on until the user turns that off`() {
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
		tap("取消")
		gone("切换到 BPF 模式")
		assertEquals(0, asked("app start"))
		assertEquals(0, opened())
		// Back without having done it.
		tap("BPF")
		tap("打开设置")
		assertEquals(1, opened())
		assertEquals("app start", last())
		text("正在切换…").assertIsDisplayed()
		// What the VPN connects directly comes from this app until then.
		assertEquals("direct", module.routes["io.github.aliothlab.approuting@0"])
		screen.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
		screen.waitForIdle()
		screen.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
		screen.waitForIdle()
		text("请先在系统设置中关闭“始终开启的 VPN”").assertIsDisplayed()
		assertEquals("app stop", last())
		assertEquals(listOf("start"), app.tunnel.asked)
		// The system ends the VPN as soon as it is not always on, before the user is back.
		tap("BPF")
		tap("打开设置")
		assertEquals("app start", last())
		app.tunnel.status.value = Status(null, Run.REVOKED)
		screen.waitForIdle()
		gone("始终开启的 VPN")
		assertEquals("app start", last())
		assertEquals(Mode.BPF, app.store.mode)
		assertNull(module.routes["io.github.aliothlab.approuting@0"])
		back()
		text("运行中").assertIsDisplayed()
	}

	@Test
	fun `a mode that cannot be used leaves the other one as it is`() {
		vpn()
		button("设置").performClick()
		tap("运行模式")
		module.exit = 127
		val works = module.installs
		module.installs = { false }
		tap("BPF")
		text("模块安装失败").assertIsDisplayed()
		assertEquals(listOf("start"), app.tunnel.asked)
		// It is there now, but only after a restart.
		module.installs = { works().also { module.set("run" to "down", "module" to "restart") } }
		tap("BPF")
		text("模块已安装，重启设备后可切换到 BPF 模式").assertIsDisplayed()
		assertEquals(listOf("start"), app.tunnel.asked)
		assertEquals(0, asked("app server set"))
		module.set("run" to "off", "module" to "ok")
		module.errors["app start"] = "kernel"
		tap("BPF")
		text("内核不支持 BPF 模式").assertIsDisplayed()
		// What was too slow to be ready in time would still come up.
		assertEquals("app stop", module.asked.last { it.first == "app start" || it.first == "app stop" }.first)
		assertEquals(listOf("start"), app.tunnel.asked)
	}

	@Test
	fun `a VPN shows only what it can do`() {
		vpn()
		tap("应用")
		gone("微信 (999)")
		tap("微博")
		gone("仅局域网")
		text("禁止联网，包括局域网").assertIsDisplayed()
		screen.shoot("route-vpn")
		tap("直连")
		// What bypasses the VPN is not rejected by it, unless the system does.
		screen.runOnIdle { app.scope.launch { app.store.set(Setting.LAN, true) } }
		screen.waitForIdle()
		tap("微博")
		text("禁止访问互联网，不限制局域网").assertIsDisplayed()
		screen.shoot("route-vpn-bypass")
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.BLOCKING)
		text("禁止联网，包括局域网").assertIsDisplayed()
		app.tunnel.status.value = app.tunnel.status.value.copy(guard = Guard.NONE)
		tap("直连")
		back()
		app.tunnel.lines = listOf(FakeModule.HELLO, """{"t":"refused","id":1,"ts":1798460000,"last":1798460000,"count":1,"proto":"tcp","dst":"203.0.113.9","dport":443,"uid":-1,"for_uid":null,"process":null,"out":2,"rule":null,"gen":1,"name":null}""", FakeModule.NOW)
		tap("连接")
		// they are read on another thread
		screen.waitUntil { screen.onAllNodesWithText("未知应用").fetchSemanticsNodes().isNotEmpty() }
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
	fun `a connection says why it was rejected although its route would let it go`() {
		vpn()
		fun refused(id: Int, dst: String, port: Int, proto: String, uid: Int, out: Int, why: String) =
			"""{"t":"refused","id":$id,"ts":1798460000,"last":1798460000,"count":1,"proto":"$proto","dst":"$dst","dport":$port,"uid":$uid,"for_uid":null,"process":null,"out":$out,"rule":${if (uid < 0) null else 1},"gen":1,"name":null,"why":"$why"}"""
		app.tunnel.lines = listOf(
			FakeModule.HELLO, refused(1, "239.255.255.250", 1900, "udp", 10_106, 1, "link"), refused(2, "192.168.1.9", 80, "tcp", 10_106, 0, "lan"),
			refused(3, "203.0.113.8", 443, "tcp", 10_106, 1, "full"), refused(4, "203.0.113.9", 0, "icmp", -1, 2, "protocol"), FakeModule.NOW,
		)
		tap("连接")
		screen.waitUntil { screen.onAllNodesWithText("微博").fetchSemanticsNodes().isNotEmpty() }
		tap("微博")
		for ((host, why) in listOf(
			"239.255.255.250" to "多播、广播和链路本地地址无法通过代理访问", "192.168.1.9" to "此应用无法排除在 VPN 之外，因此不能访问局域网", "203.0.113.8" to "同时连接数已达上限",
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
		// a ping has no port
		assertEquals(2, screen.onAllNodesWithText("203.0.113.9").fetchSemanticsNodes().size)
	}

	/** Answers what the app has asked the system for. */
	private fun answer(permission: String, yes: Boolean) = screen.activityRule.scenario.onActivity {
		val asked = shadowOf(it).lastRequestedPermission
		assertEquals(listOf(permission), asked.requestedPermissions.toList())
		if (yes) shadowOf(app).grantPermissions(permission)
		ReflectionHelpers.setField(Activity::class.java, it, "mHasCurrentPermissionsRequest", false)
		it.onRequestPermissionsResult(asked.requestCode, asked.requestedPermissions, intArrayOf(if (yes) 0 else -1), 0)
	}.also { screen.waitForIdle() }

	@Test
	fun `a VPN asks for the way to a server in the local network`() {
		app.tunnel.reason = Reason.LOCAL
		vpn()
		app.tunnel.status.value = app.tunnel.status.value.copy(server = Health.UNREACHABLE, reason = Reason.LOCAL)
		text("服务器在局域网内，需要“附近的设备”权限才能连接").assertIsDisplayed()
		screen.shoot("server-local")
		tap("授权")
		answer(Manifest.permission.ACCESS_LOCAL_NETWORK, false)
		// The same when a server is entered.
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
		app.tunnel.reason = null
		answer(Manifest.permission.ACCESS_LOCAL_NETWORK, true)
		assertEquals(listOf("test", "test"), app.tunnel.asked)
		assertEquals("192.168.1.3", app.tunnel.server!!.host)
	}

	/** A phone whose system asks who may see the list of apps. */
	@Suppress("DEPRECATION")
	private fun hyperos() = shadowOf(app.packageManager).addPermissionInfo(PermissionInfo().apply {
		name = AppList.PERMISSION
		packageName = "com.lbe.security.miui"
		protectionLevel = PermissionInfo.PROTECTION_DANGEROUS
	})

	@Test
	fun `a VPN needs the list of apps, where the user decides who may see it`() {
		hyperos()
		fun answer(yes: Boolean) = answer(AppList.PERMISSION, yes)
		// Choosing the mode asks for it.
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
		screen.waitUntil { screen.onAllNodesWithText("未知应用（UID 10338）").fetchSemanticsNodes().isNotEmpty() }
		back()
		tap("应用")
		text("系统未授予“获取应用列表”权限。未显示的应用无法设置出站。").assertIsDisplayed()
		screen.shoot("list-denied")
		// Refused for good, the system answers at once.
		tap("授权")
		answer(false)
		assertEquals(listOf(Settings.ACTION_APPLICATION_DETAILS_SETTINGS), opened())
		tap("授权")
		answer(true)
		screen.waitUntil { screen.onAllNodesWithText("无法读取应用列表").fetchSemanticsNodes().isEmpty() }
	}

	@Test
	fun `the module needs nobody's permission to list the apps`() {
		hyperos()
		apps()
		gone("无法读取应用列表")
		screen.activityRule.scenario.onActivity { assertNull(shadowOf(it).lastRequestedPermission) }
	}
}
