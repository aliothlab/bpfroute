// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.CornerSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.Velocity
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import io.github.aliothlab.approuting.R
import kotlin.math.roundToInt
import kotlinx.coroutines.launch

/** The window of the dialog or sheet that contains this. */
@Composable
fun dialogWindow() = (LocalView.current.parent as? DialogWindowProvider)?.window

/**
 * A modal bottom sheet, as that of Material is still experimental. [content] receives a function that closes the sheet
 * and then runs an action.
 */
@Composable
fun Sheet(onDismiss: () -> Unit, content: @Composable ColumnScope.((then: () -> Unit) -> Unit) -> Unit) {
	val scope = rememberCoroutineScope()
	val enter = MaterialTheme.motionScheme.defaultSpatialSpec<Float>()
	val leave = MaterialTheme.motionScheme.defaultEffectsSpec<Float>()
	/** Offset of the sheet relative to its height, 1 if it is not visible. */
	val away = remember { Animatable(1f) }
	var height by remember { mutableIntStateOf(0) }

	fun close(then: () -> Unit = {}) {
		scope.launch {
			away.animateTo(1f, leave)
			onDismiss()
			then()
		}
	}

	fun drag(delta: Float): Float {
		if (height == 0) return 0f
		val old = away.targetValue
		val new = (old + delta / height).coerceIn(0f, 1f)
		scope.launch { away.snapTo(new) }
		return (new - old) * height
	}

	fun release(velocity: Float) = if (away.value > .3f || velocity > 1500f) close() else scope.launch { away.animateTo(0f, enter) }.let {}

	Dialog({ close() }, DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
		val window = dialogWindow()
		SideEffect {
			window?.setDimAmount(0f)
			window?.setWindowAnimations(0)
		}
		LaunchedEffect(Unit) { away.animateTo(0f, enter) }
		// Dragging down moves the sheet if the content is scrolled to the top.
		val nested = remember {
			object : NestedScrollConnection {
				override fun onPreScroll(available: Offset, source: NestedScrollSource) =
					if (available.y < 0 && away.value > 0f && !away.isRunning) Offset(0f, drag(available.y)) else Offset.Zero

				override fun onPostScroll(consumed: Offset, available: Offset, source: NestedScrollSource) =
					if (available.y > 0 && source == NestedScrollSource.UserInput) Offset(0f, drag(available.y)) else Offset.Zero

				override suspend fun onPreFling(available: Velocity): Velocity {
					if (away.value == 0f || away.isRunning) return Velocity.Zero
					release(available.y)
					return available
				}
			}
		}
		Box(Modifier.fillMaxSize(), Alignment.BottomCenter) {
			Box(
				Modifier.fillMaxSize().graphicsLayer { alpha = (1 - away.value).coerceIn(0f, 1f) }
					.background(MaterialTheme.colorScheme.scrim.copy(alpha = .32f)).clickable(null, null) { close() }.clearAndSetSemantics {},
			)
			Surface(
				Modifier.statusBarsPadding().padding(top = 24.dp).widthIn(max = MAX_WIDTH).fillMaxWidth().onSizeChanged { height = it.height }
					.offset { IntOffset(0, (away.value * height).roundToInt().coerceAtLeast(0)) }
					.graphicsLayer { alpha = if (height == 0) 0f else 1f }
					.draggable(rememberDraggableState { drag(it) }, Orientation.Vertical, onDragStopped = { release(it) })
					.nestedScroll(nested),
				MaterialTheme.shapes.extraLarge.copy(bottomStart = CornerSize(0.dp), bottomEnd = CornerSize(0.dp)),
				MaterialTheme.colorScheme.surfaceContainerLow,
			) {
				Column {
					val collapse = stringResource(R.string.a11y_collapse)
					Box(
						Modifier.align(Alignment.CenterHorizontally).clearAndSetSemantics {
							contentDescription = collapse
							onClick {
								close()
								true
							}
						}.padding(48.dp, 16.dp).size(32.dp, 4.dp).background(MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = .6f), CircleShape),
					)
					Column(
						Modifier.verticalScroll(rememberScrollState()).navigationBarsPadding().imePadding().padding(start = 16.dp, end = 16.dp, bottom = 24.dp),
						Arrangement.spacedBy(ListItemDefaults.SegmentedGap),
					) { content(::close) }
				}
			}
		}
	}
}
