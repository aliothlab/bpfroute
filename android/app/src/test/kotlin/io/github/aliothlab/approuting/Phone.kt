// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.net.InetAddresses
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.junit4.AndroidComposeTestRule
import io.github.aliothlab.approuting.core.App as Row
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Kind
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.core.Role
import io.github.aliothlab.approuting.data.Catalog
import java.io.File

/** The app on a phone with these apps, whose module is a [FakeModule]. */
class TestApp : App() {
	val module = FakeModule()
	var apps = APPS

	override fun onCreate() {
		super.onCreate()
		module.keyFile = File(noBackupFilesDir, "server.key")
		module.packages = apps.filter { !it.clone }.flatMap { a -> a.members.map { Installed(it.packageName, a.uid, null) } }
	}

	val tunnel = FakeVpn()

	/** What the engine tells apart, but for a few characters. */
	override fun kind(text: String): Kind {
		val address = if ("://" in text) Regex("(?:tls://|https://(?=[^/]+/))([^/]+).*").matchEntire(text)?.groupValues?.get(1) ?: return Kind.WRONG else text
		// Robolectric asks the DNS of this computer about names.
		if (address.any { it !in "0123456789abcdefABCDEF:." } || !InetAddresses.isNumericAddress(address)) return if (address != text && address.any(Char::isLetter)) Kind.NAME else Kind.WRONG
		return InetAddresses.parseNumericAddress(address).run { if (isAnyLocalAddress || isLoopbackAddress || isLinkLocalAddress || isMulticastAddress) Kind.WRONG else Kind.ADDRESS }
	}

	public override fun backends() = mapOf(Mode.VPN to tunnel, Mode.BPF to Module(module, File(noBackupFilesDir, "server.key")))

	public override fun catalog() = object : Catalog {
		override fun changed() = false
		override fun load(all: List<Installed>) = apps
		override fun icon(app: Row): Drawable = letter(app)
	}

	/** Gives the module a server and some routes. */
	fun sample(run: String) {
		module.server("sg.example.net")
		val direct = listOf("a10101@0", "a10102@0", "a10103@0", "a10104@0", "a10105@0", "a10106@0", "a10101@999", "a10109@0").map { "com.example.$it" } +
			listOf("com.qti.phone@0", "com.qualcomm.qti.cne@0", "com.android.captiveportallogin@0")
		module.routes = (direct.associateWith { "direct" } + mapOf("com.example.a10107@0" to "block", "com.example.a10108@0" to "lan-only")).toSortedMap()
		if (run != "off") module.set("run" to run, "server" to "ok", "since" to 1)
	}

	fun connections() {
		val start = System.currentTimeMillis() / 1000 - 600
		fun begin(id: Int, uid: Int, host: String?, out: Int, whose: Int? = null, process: String? = null) =
			"""{"t":"begin","id":$id,"ts":${start + id * 10},"proto":"tcp","dst":"203.0.113.$id","dport":443,"uid":$uid,"for_uid":$whose,"process":${process?.let { "\"$it\"" }},"out":$out,"rule":2,"gen":7,"name":${host?.let { "\"$it\"" }}}"""
		fun refused(id: Int, uid: Int, host: String?, port: Int, count: Int) =
			"""{"t":"refused","id":$id,"ts":${start + 40},"last":${start + if (count > 1) 170 else 40},"count":$count,"proto":"udp","dst":"192.168.1.1","dport":$port,"uid":$uid,"for_uid":null,"process":null,"out":2,"rule":1,"gen":7,"name":${host?.let { "\"$it\"" }}}"""
		module.flows = listOf(
			FakeModule.HELLO, begin(1, 10_100, "szminorshort.weixin.qq.com", 1), begin(13, 10_100, "szminorshort.weixin.qq.com", 0), begin(2, 10_109, "api.github.com", 1), begin(3, 10_109, "api.github.com", 1),
			"""{"t":"end","id":2,"ts":null}""", refused(4, 10_106, "api.weibo.cn", 443, 1), refused(12, 10_106, null, 53, 3_766), begin(5, 0, "time.android.com", 0, process = "netd"),
			begin(6, 10_130, "play.googleapis.com", 1, 10_110), begin(7, 10_999, null, 1),
			begin(8, 10_130, "play.googleapis.com", 1, 10_111), begin(9, 10_207, "ims.example.net", 0, process = "com.qti.phone:remote"),
			begin(10, 10_207, "ims.example.net", 0, process = "com.android.ims.shared"), begin(11, 10_207, "ims.example.net", 0), FakeModule.NOW,
		)
		fun rule(n: Int, text: String, kind: String) = """{"t":"rule","n":$n,"text":"$text","kind":"$kind"}"""
		module.rules = listOf(
			"""{"t":"rules","gen":7}""", rule(1, "app(com.example.a10107) -> reject", "app"), rule(2, "uid(1051) && dport(853, 443) -> reject", "dns"),
			rule(3, "system(essential) -> direct", "exempt"), rule(4, "daddr(@private) -> direct", "lan"), rule(5, "app(com.example.a10101) -> direct", "app"),
			rule(6, "final -> server", "final"),
		)
	}

	private fun letter(app: Row): Drawable {
		val b = Bitmap.createBitmap(192, 192, Bitmap.Config.ARGB_8888)
		val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.HSVToColor(floatArrayOf(app.uid * 47f % 360, .7f, .75f)) }
		Canvas(b).apply {
			drawRoundRect(0f, 0f, 192f, 192f, 56f, 56f, paint)
			paint.color = Color.WHITE
			paint.textSize = 96f
			paint.textAlign = Paint.Align.CENTER
			drawText(app.label.take(1), 96f, 130f, paint)
		}
		return BitmapDrawable(resources, b)
	}

	companion object {
		private var next = 10_100
		private val NAMES = listOf(
			"微信" to "wei xin", "支付宝" to "zhi fu bao", "哔哩哔哩" to "bi li bi li", "淘宝" to "tao bao", "小红书" to "xiao hong shu", "知乎" to "zhi hu",
			"微博" to "wei bo", "美团" to "mei tuan", "网易云音乐" to "wang yi yun yin yue", "GitHub" to "", "Telegram" to "", "YouTube" to "", "Chrome" to "",
			"Reddit" to "", "Spotify" to "", "Signal" to "", "X" to "", "Obsidian" to "", "F-Droid" to "", "Steam" to "",
		)
		val APPS = NAMES.map { (name, latin) -> app(next++, name, "com.example.a$next", latin = latin, installed = 1_700_000_000_000 + next * 100_000_000L) } + listOf(
			app(99_910_100, "微信", "com.example.a10101", clone = true, installed = 1_790_000_000_000, latin = "wei xin"),
			app(10_207, "通话服务", "com.qti.phone", "com.qti.xdivert", "org.codeaurora.ims", role = Role.PHONE, preinstalled = true),
			app(10_143, "移动网络服务", "com.qualcomm.qti.cne", "vendor.qti.iwlan", role = Role.NETWORK, preinstalled = true),
			app(10_144, "WLAN 登录", "com.android.captiveportallogin", role = Role.PORTAL, preinstalled = true),
			app(10_130, "下载管理器", "com.android.providers.downloads", "com.android.mtp", "com.android.soundpicker", preinstalled = true),
			app(1_000, "Android 系统", *Array(12) { "com.android.core$it" }, preinstalled = true),
			app(1_001, "电话", "com.android.phone", role = Role.PHONE, preinstalled = true),
		)
	}
}

/** Saves what is on the screen, dialogs and menus included, under build/screens. */
fun AndroidComposeTestRule<*, *>.shoot(name: String) {
	val file = File("build/screens/$name.png").apply { parentFile!!.mkdirs() }
	val views = onAllNodes(isRoot()).fetchSemanticsNodes().map { (it.root as ViewRootForTest).view.rootView }
	val all = onAllNodes(isRoot())[0].captureToImage().asAndroidBitmap().copy(Bitmap.Config.ARGB_8888, true)
	runOnUiThread {
		for (view in views.drop(1)) {
			val at = IntArray(2).also(view::getLocationOnScreen)
			Canvas(all).apply { translate(at[0].toFloat(), at[1].toFloat()) }.let(view::draw)
		}
	}
	file.outputStream().use { all.compress(Bitmap.CompressFormat.PNG, 100, it) }
}
