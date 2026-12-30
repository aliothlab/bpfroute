// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import androidx.activity.BackEventCompat
import androidx.activity.compose.PredictiveBackHandler
import androidx.compose.animation.core.Animatable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.hideFromAccessibility
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.util.lerp
import io.github.aliothlab.approuting.core.Route
import java.io.Serializable
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.launch

sealed interface Page : Serializable {
	/** The UID of the app to which it belongs. */
	val uid: Int? get() = null

	data object Home : Page
	data object Apps : Page
	data object Activity : Page
	data class AppActivity(override val uid: Int) : Page
	/** [source] distinguishes connections to the same [host] that are listed separately on the page of the app. */
	data class HostActivity(override val uid: Int, val host: String, val outcome: Route?, val source: Source) : Page
	/** [hit] is the rule to highlight. */
	data class CurrentRules(val hit: Int? = null) : Page
	data class ServerForm(val paste: Boolean = false) : Page
	data object Settings : Page
	data object Licenses : Page
	data class License(val library: String) : Page
}

/**
 * Displays the last page of [stack]. New pages slide in from the end and push the previous one back. During a back
 * gesture, the page shrinks to 90 %, and the previous one is visible behind it.
 */
@Composable
fun Pages(stack: List<Page>, onBack: () -> Unit, content: @Composable (Page) -> Unit) {
	val saved = rememberSaveableStateHolder()
	val spatial = MaterialTheme.motionScheme.defaultSpatialSpec<Float>()
	val effects = MaterialTheme.motionScheme.defaultEffectsSpec<Float>()
	/** 0 when the top page has been added, 1 when it is in place. */
	val slide = remember { Animatable(1f) }
	val fade = remember { Animatable(1f) }
	var shown by remember { mutableStateOf(stack) }
	/** The page that is being removed. */
	var leaving by remember { mutableStateOf<Page?>(null) }
	var gesture by remember { mutableFloatStateOf(0f) }
	var side by remember { mutableFloatStateOf(1f) }

	LaunchedEffect(stack) {
		val before = shown
		if (before == stack) return@LaunchedEffect
		shown = stack
		if (stack.size > before.size) {
			leaving = null
			gesture = 0f
			slide.snapTo(0f)
			fade.snapTo(0f)
			launch { fade.animateTo(1f, effects) }
			slide.animateTo(1f, spatial)
		} else {
			leaving = before.last()
			slide.snapTo(1f)
			fade.snapTo(1f)
			launch { fade.animateTo(0f, effects) }
			slide.animateTo(0f, spatial)
			leaving = null
			gesture = 0f
			slide.snapTo(1f)
			fade.snapTo(1f)
			saved.removeState(before.last())
		}
	}

	PredictiveBackHandler(stack.size > 1 && leaving == null) { events ->
		try {
			events.collect {
				gesture = it.progress
				side = if (it.swipeEdge == BackEventCompat.EDGE_RIGHT) -1f else 1f
			}
			onBack()
		} catch (e: CancellationException) {
			Animatable(gesture).animateTo(0f, spatial) { gesture = value }
			throw e
		}
	}

	val top = leaving ?: shown.last()
	val under = if (leaving != null) shown.last() else shown.getOrNull(shown.size - 2)
	Box(Modifier.fillMaxSize()) {
		for (page in listOfNotNull(under.takeIf { leaving != null || gesture > 0f || slide.value < 1f }, top)) key(page) {
			saved.SaveableStateProvider(page) {
				Box(
					Modifier.fillMaxSize().then(if (page == top) Modifier else Modifier.semantics { hideFromAccessibility() }).graphicsLayer {
						val out = leaving != null
						if (page != top) {
							translationX = if (gesture > 0f) 0f else -72.dp.toPx() * slide.value
							return@graphicsLayer
						}
						val size = 1f - .1f * gesture
						scaleX = size
						scaleY = size
						translationX = side * 12.6.dp.toPx() * gesture + if (out) side * 110.dp.toPx() * (1 - slide.value) else 96.dp.toPx() * (1 - slide.value)
						alpha = fade.value
						val corner = lerp(0f, 32f, (gesture * 2).coerceAtMost(1f)).dp
						clip = gesture > 0f
						shape = RoundedCornerShape(corner)
					},
				) { content(page) }
			}
		}
	}
}
