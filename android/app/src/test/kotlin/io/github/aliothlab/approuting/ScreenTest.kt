// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import android.app.LocaleManager
import android.content.ClipData
import android.content.ClipboardManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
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
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollToKeyAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToKey
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeLeft
import androidx.compose.ui.test.swipeRight
import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.data.Store
import io.github.aliothlab.approuting.ui.AppIcon
import io.github.aliothlab.approuting.ui.LocalIcons
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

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
			Triple(Module.NO_ROOT, null, "无法获取 root 权限。请在 root 管理器中授予权限，然后重试。"),
			Triple(127, null, "未安装 bpfroute 模块"),
			Triple(1, null, "bpfroute 模块版本过低。请更新模块，然后重试。"),
			Triple(0, "kernel", "此设备的内核不支持 BPF 模式"),
		)) {
			module.exit = exit
			module.errors.clear()
			if (code != null) module.errors["app state"] = code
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
		text("此域名由当前网络的 DNS 解析，网络提供方可以看到该域名。使用 IP 地址可避免这种情况。").assertIsDisplayed()
		fields[1].performTextInput("84x43")
		fields[1].performTextReplacement("8443")
		fields[2].performTextInput("short")
		tap("保存")
		text("密码无效。应为 44 个字符，以“=”结尾。").assertIsDisplayed()
		assertEquals(0, asked("app server test"))
		fields[2].performTextReplacement(FakeModule.KEY)
		tap("保存")
		assertEquals(1, asked("app server test"))
		assertEquals("host vps.example.com\nport 8443\nkey ${FakeModule.KEY}\nend\n", module.asked.single { it.first == "app server set" }.second)
		text("可以开启了").assertIsDisplayed()
		text("所有应用将使用代理。可以先设置各应用的去向，再开启。").assertIsDisplayed()
		screen.shoot("home-ready")
		text("vps.example.com").assertExists()
		// Nothing was set or turned on by itself.
		assertEquals(0, asked("app routes set") + asked("app start"))
		button("分流").performClick()
		screen.waitForIdle()
		text("已开启").assertIsDisplayed()
		button("分流").performClick()
		screen.waitForIdle()
		text("已关闭").assertIsDisplayed()
	}

	@Test
	fun `routes can be set before there is a server`() {
		tap("BPF")
		screen.shoot("home-server")
		gone("网络活动")
		text("应用").performScrollTo()
		tap("应用")
		tap("微博")
		tap("直接连接")
		assertEquals(mapOf("com.example.a10107@0" to "direct"), module.routes.toMap())
		screen.onAllNodesWithText("直接连接").onFirst().performClick()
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
		text("服务器没有响应。请检查密码和设备时间。").assertIsDisplayed()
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
		text("剪贴板中没有服务器链接").assertIsDisplayed()
	}

	@Test
	fun `an existing server is taken over`() {
		module.mine = false
		ready("off")
		assertEquals(1, asked("app server adopt"))
		text("已关闭").assertIsDisplayed()
		text("“禁止联网”仅在开启时生效").assertIsDisplayed()
		screen.shoot("home-off")
	}

	@Test
	fun `turning on and off`() {
		ready("off")
		button("分流").assertIsOff().performClick()
		screen.waitForIdle()
		button("分流").assertIsOn()
		text("已开启").assertIsDisplayed()
		screen.shoot("home-on")
		button("分流").performClick()
		screen.waitForIdle()
		text("已关闭").assertIsDisplayed()
		assertEquals("off", module.state.value.getString("run"))
	}

	@Test
	fun `every state shows on the home page`() {
		ready()
		for ((name, fields, says) in listOf(
			Triple("offline", arrayOf<Pair<String, Any?>>("net" to false), "无法访问互联网"),
			Triple("server", arrayOf("net" to true, "server" to "unreachable"), "无法连接到服务器"),
			Triple("name", arrayOf("server" to "unresolved"), "无法解析服务器地址"),
			Triple("reply", arrayOf("server" to "silent"), "服务器没有响应"),
			Triple("hold", arrayOf("run" to "hold"), "切换未完成"),
			Triple("config", arrayOf("run" to "bad"), "配置文件有错误"),
			Triple("down", arrayOf("run" to "down"), "bpfroute 模块未运行"),
		)) {
			module.set(*fields)
			screen.waitForIdle()
			text(says).assertIsDisplayed()
			screen.shoot("home-$name")
		}
		module.set("run" to "starting")
		screen.mainClock.autoAdvance = false
		screen.mainClock.advanceTimeBy(1500)
		text("正在连接…").assertIsDisplayed()
		screen.shoot("home-starting")
	}

	@Test
	fun `revoked root access is reported and recovers`() {
		ready()
		module.exit = Module.NO_ROOT
		screen.runOnIdle { app.store.retry() }
		screen.waitForIdle()
		text("无法获取 root 权限").assertIsDisplayed()
		button("分流").performClick()
		screen.waitForIdle()
		text("需要 root 权限才能更改设置").assertIsDisplayed()
		assertEquals(0, asked("app stop"))
		module.exit = 0
		tap("重试")
		text("已开启").assertIsDisplayed()
	}

	@Test
	fun `a failed start is explained`() {
		ready("off")
		module.errors["app start"] = "kernel"
		button("分流").performClick()
		screen.waitForIdle()
		text("无法开启").assertIsDisplayed()
		text("此设备的内核不支持 BPF 模式").assertIsDisplayed()
	}

	private fun apps() {
		ready()
		tap("应用")
	}

	@Test
	fun `the route of an app changes`() {
		apps()
		screen.shoot("apps")
		list().performScrollToKey(10_109)
		tap("GitHub")
		text("默认").assertIsSelected()
		screen.shoot("route")
		tap("直接连接")
		assertEquals("direct", module.routes["com.example.a10110@0"])
		gone("禁止访问互联网和局域网")
	}

	@Test
	fun `a refused change is taken back`() {
		apps()
		module.errors["app routes set"] = "syntax"
		tap("微博")
		tap("默认")
		text("无法保存更改").assertIsDisplayed()
		assertEquals("block", module.routes["com.example.a10107@0"])
		text("禁止联网").assertIsDisplayed()
	}

	@Test
	fun `taking the network from what calls need is confirmed`() {
		apps()
		list().performScrollToKey(10_207)
		tap("通话服务")
		text("com.qti.xdivert").assertIsDisplayed()
		screen.shoot("route-shared")
		tap("默认")
		assertFalse("com.qti.phone@0" in module.routes)
		tap("通话服务")
		tap("禁止联网")
		text("要更改“通话服务”的去向吗？").assertIsDisplayed()
		text("通话、短信和 WLAN 通话可能无法使用。").assertIsDisplayed()
		screen.shoot("confirm")
		tap("取消")
		assertFalse("com.qti.phone@0" in module.routes)
		tap("通话服务")
		tap("禁止联网")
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
		list().performScrollToKey(1_000)
		tap("系统（共用）")
		text("默认").assertIsSelected()
		tap("还有 4 个应用")
		text("com.android.core11").performScrollTo().assertIsDisplayed()
		screen.shoot("route-core")
		text("直接连接").performScrollTo()
		tap("直接连接")
		assertEquals("direct", module.routes["com.android.core0@0"])
		list().performScrollToKey(1_000)
		tap("系统（共用）")
		text("禁止联网").performScrollTo()
		tap("禁止联网")
		text("系统服务将无法联网，设备时间也不再同步。时间偏差超过 30 秒后，将无法连接代理。").assertIsDisplayed()
	}

	@Test
	fun `an app that cannot connect through the proxy is marked`() {
		ready()
		screen.onAllNodes(hasText("无法通过代理连接", substring = true)).assertCountEquals(0)
		module.troubles.value = listOf(FakeModule.trouble(10_109, 5, "api.github.com"), FakeModule.trouble(10_130, 3, null), FakeModule.trouble(0, 9, null))
		screen.waitForIdle()
		text("已开启").assertIsDisplayed()
		text("2 个应用无法通过代理连接").assertExists()
		screen.shoot("home-trouble")
		tap("应用")
		// Also one that is hidden otherwise.
		text("下载管理器").assertIsDisplayed()
		text("最近 5 个连接没有收到数据").assertIsDisplayed()
		screen.shoot("apps-trouble")
		tap("GitHub")
		screen.onNode(hasText("最近一个是 api.github.com", substring = true)).assertIsDisplayed()
		screen.shoot("route-trouble")
		tap("直接连接")
		module.troubles.value = emptyList()
		screen.waitForIdle()
		gone("最近 5 个连接没有收到数据")
		gone("无法通过代理连接")
		text("“GitHub”已改为“直接连接”").assertIsDisplayed()
	}

	private fun top(name: String) = text(name).getUnclippedBoundsInRoot().top

	@Test
	fun `a changed row goes to its new group, and back`() {
		apps()
		for (group in listOf("仅限局域网", "直接连接")) assertTrue(top("禁止联网") < screen.onAllNodesWithText(group).onLast().getUnclippedBoundsInRoot().top)
		assertTrue(top("微博") < top("仅限局域网"))
		tap("微博")
		tap("仅限局域网")
		text("“微博”已改为“仅限局域网”").assertIsDisplayed()
		gone("禁止联网")
		assertTrue(top("仅限局域网") < top("美团") && top("美团") < top("微博"))
		tap("撤销")
		assertTrue(top("禁止联网") < top("微博") && top("微博") < top("仅限局域网"))
		// Set to what the default is already: a group of its own.
		tap("微博")
		screen.onAllNodes(hasText("使用代理") and hasAnyAncestor(isDialog())).onLast().performClick()
		screen.waitForIdle()
		list().performScrollToKey("section PROXY")
		text("微博").assertIsDisplayed()
		list().performScrollToKey("section default")
		text("默认（使用代理）").assertIsDisplayed()
		screen.shoot("apps-groups")
	}

	@Test
	fun `the rows below stay where they are when one leaves`() {
		apps()
		for (first in listOf("section DIRECT", 10_103)) {
			list().performScrollToKey(first)
			val before = top("网易云音乐")
			tap("淘宝")
			screen.onAllNodes(hasText("仅限局域网") and hasAnyAncestor(isDialog())).onLast().performClick()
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
		text("默认（使用代理）").assertIsDisplayed()
		gone("微博")
		screen.shoot("apps-reversed")
		choose("按去向", "按名称")
		gone("默认（使用代理）")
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
		list().performScrollToKey(10_207)
		tap("通话服务")
		tap("默认")
		list().performScrollToKey(10_207)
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
		val store = { Store(app, Module(module), CoroutineScope(Dispatchers.Unconfined), app.catalog()) }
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
		val store = Store(app, Module(module), CoroutineScope(Dispatchers.Unconfined), app.catalog())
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
		tap("直接连接")
		text("现有配置文件包含按域名或 IP 地址编写的规则。请按 bpfroute 模块的说明更改配置文件，然后重试。").assertIsDisplayed()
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
		back()
		text("应用").assertIsDisplayed()
		gone("没有与“abc”匹配的应用")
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
		tap("更改去向")
		screen.shoot("pick-route")
		screen.onAllNodes(hasText("使用代理") and hasAnyAncestor(isDialog())).onLast().performClick()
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
		text("更改去向").assertIsNotEnabled()
		tap("反选")
		text("更改去向").assertIsEnabled()
		tap("反选")
		text("更改去向").assertIsNotEnabled()
		tap("全选")
		text("更改去向").assertIsEnabled()
		tap("全选")
		text("更改去向").assertIsNotEnabled()
		back()
		gone("全选")
		text("搜索应用").assertIsEnabled()
	}

	@Test
	fun `the default route changes`() {
		apps()
		screen.onAllNodesWithText("直接连接").onFirst().performClick()
		screen.waitForIdle()
		assertEquals("direct", module.default)
		text("默认去向已改为“直接连接”").assertIsDisplayed()
		tap("撤销")
		assertEquals("proxy", module.default)
	}

	@Test
	fun `what was changed is said for ten seconds`() {
		apps()
		screen.mainClock.autoAdvance = false
		screen.onAllNodesWithText("直接连接").onFirst().performClick()
		screen.mainClock.advanceTimeBy(9_000)
		text("撤销").assertIsDisplayed()
		screen.mainClock.advanceTimeBy(3_000)
		gone("撤销")
		assertEquals("direct", module.default)
	}

	@Test
	fun `what was changed can be swiped away to either side`() {
		apps()
		for ((route, swipe) in listOf<Pair<String, TouchInjectionScope.() -> Unit>>("直接连接" to { swipeRight() }, "使用代理" to { swipeLeft() })) {
			screen.onAllNodesWithText(route).onFirst().performClick()
			screen.waitForIdle()
			text("默认去向已改为“$route”").performTouchInput(swipe)
			screen.waitForIdle()
			gone("撤销")
		}
		assertEquals("proxy", module.default)
	}

	private fun activity() {
		app.connections()
		ready()
		tap("网络活动")
	}

	@Test
	fun `network activity, down to the rule`() {
		activity()
		text("已卸载的应用（用户 ID 10999）").assertIsDisplayed()
		text("系统进程").assertIsDisplayed()
		screen.shoot("activity")
		tap("GitHub")
		text("2 个连接 · 9 分钟前").assertIsDisplayed()
		screen.shoot("activity-app")
		tap("api.github.com")
		text("203.0.113.3:443").assertIsDisplayed()
		screen.shoot("activity-host")
		tap("规则 2")
		text("让系统 DNS 改用普通查询，以便识别域名").assertIsDisplayed()
		text("通话、短信、WLAN 登录和时间同步").assertIsDisplayed()
		screen.shoot("rules")
		repeat(4) { back() }
		text("已开启").assertIsDisplayed()
	}

	@Test
	fun `what one app does for another is told on both pages`() {
		activity()
		list().performScrollToKey(10_111)
		text("由“下载管理器”建立 · 8 分钟前").assertIsDisplayed()
		list().performScrollToKey(10_130)
		tap("下载管理器")
		for (whose in listOf("用于“Telegram”", "用于“YouTube”")) text(whose).assertIsDisplayed()
		screen.onAllNodesWithText("play.googleapis.com").assertCountEquals(2)
		gone("最近访问")
		screen.shoot("activity-for")
		screen.onAllNodesWithText("play.googleapis.com").onLast().performClick()
		screen.waitForIdle()
		text("用于“YouTube” · 1 个连接").assertIsDisplayed()
		text("203.0.113.8:443").assertIsDisplayed()
		gone("203.0.113.6:443")
		repeat(2) { back() }
		list().performScrollToKey(10_111)
		tap("YouTube")
		text("由“下载管理器”建立").assertIsDisplayed()
		text("1 个连接 · 8 分钟前").assertIsDisplayed()
		screen.shoot("activity-by")
	}

	@Test
	fun `apps that share a uid are told apart by their process`() {
		activity()
		tap("通话服务")
		for (who in listOf("com.qti.phone", "com.android.ims.shared", "未识别的进程")) text(who).assertIsDisplayed()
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
		screen.onAllNodesWithText("直接连接").onFirst().performClick()
		screen.onNode(hasText("系统进程") and hasText("直接连接", substring = true)).assertIsDisplayed()
		gone("微博")
		tap("全部")
		text("GitHub").assertIsDisplayed()
		tap("清除")
		text("没有网络活动").assertIsDisplayed()
		screen.shoot("activity-none")
	}

	@Test
	fun `the server page`() {
		ready()
		tap("服务器")
		text("延迟 86 毫秒").assertIsDisplayed()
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
		text("$version (bpfroute f4eca8b)").assertIsDisplayed()
		screen.shoot("settings")
		tap("语言")
		screen.shoot("language")
		tap("English")
		assertEquals("en", app.getSystemService(LocaleManager::class.java).applicationLocales.toLanguageTags())
	}

	@Test
	fun `licenses`() {
		ready()
		button("设置").performClick()
		screen.waitForIdle()
		tap("第三方许可")
		screen.shoot("licenses")
	}

	@Test
	fun `an open sheet survives rotation`() {
		apps()
		tap("微博")
		screen.activityRule.scenario.recreate()
		screen.waitForIdle()
		text("禁止访问互联网和局域网").assertIsDisplayed()
		tap("直接连接")
		assertEquals("direct", module.routes["com.example.a10107@0"])
	}

	@Test
	fun `switches say what they are`() {
		ready()
		screen.onNode(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Switch)).assertIsOn()
		assertTrue(screen.onAllNodes(hasContentDescription("分流")).fetchSemanticsNodes().size == 1)
	}
}
