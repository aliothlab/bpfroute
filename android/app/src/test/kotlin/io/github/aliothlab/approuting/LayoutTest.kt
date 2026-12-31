// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import androidx.activity.compose.setContent
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performClick
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.style.TextOverflow
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.ui.Overlay
import io.github.aliothlab.approuting.ui.Page
import io.github.aliothlab.approuting.ui.Root
import io.github.aliothlab.approuting.ui.Source
import io.github.aliothlab.approuting.ui.Ui
import io.github.aliothlab.approuting.ui.rememberUi
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** Checks all pages in all layouts for truncated text. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [37], application = TestApp::class)
class LayoutTest {
	@get:Rule
	val screen = createAndroidComposeRule<MainActivity>()
	private val app get() = RuntimeEnvironment.getApplication() as TestApp
	private lateinit var ui: Ui
	private val cut = mutableListOf<String>()

	private fun look(name: String) {
		screen.waitForIdle()
		screen.shoot(name)
		val texts = screen.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.GetTextLayoutResult), useUnmergedTree = true).fetchSemanticsNodes()
		for (node in texts) {
			val layouts = mutableListOf<TextLayoutResult>()
			check(node.config[SemanticsActions.GetTextLayoutResult].action!!(layouts))
			val layout = layouts.first()
			val text = node.config.getOrNull(SemanticsProperties.Text)?.joinToString() ?: continue
			if (layout.isCut && layout.layoutInput.overflow != TextOverflow.Ellipsis) cut += "$name: $text"
		}
	}

	/** Ignores rounding errors. */
	private val TextLayoutResult.isCut
		get() = multiParagraph.height > size.height + 2 || (0..<lineCount).any { getLineRight(it) - getLineLeft(it) > size.width + 2 }

	private fun tour(kind: String) {
		screen.runOnUiThread {
			screen.activity.setContent {
				ui = rememberUi(app.store)
				Root(ui, app.icons)
			}
		}
		look("$kind-first")
		app.sample("on")
		app.connections()
		app.module.troubles.value = listOf(FakeModule.trouble(10_109, 5, "api.github.com"), FakeModule.trouble(10_130, 3, null))
		screen.runOnIdle { app.store.retry() }
		screen.onNode(hasText("BPF")).performScrollTo().performClickAndWait()
		look("$kind-home")
		val pages = listOf(
			Page.Apps, Page.CurrentRules(2), Page.Activity, Page.AppActivity(10_130), Page.HostActivity(10_109, "api.github.com", Route.PROXY, Source()), Page.ServerForm(), Page.Settings, Page.Licenses, Page.License("tokio"),
		)
		for (page in pages) {
			screen.runOnIdle { ui.open(page) }
			look("$kind-${page.toString().substringBefore('(')}")
			if (page != Page.Activity && page !is Page.AppActivity) screen.runOnIdle { ui.back() }
		}
		for ((name, overlay) in listOf(
			"route" to Overlay.RouteOf(setOf(10_207)), "trouble" to Overlay.RouteOf(setOf(10_109)), "routes" to Overlay.RouteOf(setOf(10_100, 10_101)), "core" to Overlay.RouteOf(setOf(1_000)),
			"default" to Overlay.DefaultRoute, "default-confirm" to Overlay.Confirm(emptySet(), Route.BLOCK, setOf(10_207, 10_144, 1_000)),
			"confirm" to Overlay.Confirm(setOf(10_207, 10_144, 1_000), Route.BLOCK, setOf(10_207, 10_144, 1_000)), "language" to Overlay.Language,
		)) {
			screen.runOnIdle { ui.overlay = overlay }
			look("$kind-sheet-$name")
			screen.runOnIdle { ui.overlay = null }
		}
		assertEquals(emptyList<String>(), cut)
	}

	private fun SemanticsNodeInteraction.performClickAndWait() {
		performClick()
		screen.waitForIdle()
	}

	@Test
	@Config(qualifiers = "zh-rCN-w360dp-h640dp-xhdpi", fontScale = 2f)
	fun `Chinese, small, large text`() = tour("zh200")

	@Test
	@Config(qualifiers = "en-rUS-w360dp-h640dp-xhdpi", fontScale = 2f)
	fun `English, small, large text`() = tour("en200")

	@Test
	@Config(qualifiers = "en-rUS-w412dp-h892dp-night-xhdpi")
	fun `English, dark`() = tour("dark")

	@Test
	@Config(qualifiers = "zh-rCN-w892dp-h412dp-land-xhdpi")
	fun `Chinese, landscape`() = tour("land")
}
