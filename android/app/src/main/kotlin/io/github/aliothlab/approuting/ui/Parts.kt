// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.graphics.Bitmap
import android.util.LruCache
import androidx.annotation.DrawableRes
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.ListItemColors
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.LineBreak
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.coerceAtMost
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.core.App
import io.github.aliothlab.approuting.data.Catalog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Longer lines are difficult to read on wide screens. */
val MAX_WIDTH = 640.dp

/** Width of the content of a page, without margins. */
@Composable
fun contentWidth(): Dp {
	val insets = WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal).asPaddingValues()
	val direction = LocalLayoutDirection.current
	val window = LocalWindowInfo.current.containerDpSize.width - insets.calculateStartPadding(direction) - insets.calculateEndPadding(direction)
	return window.coerceAtMost(MAX_WIDTH) - 32.dp
}

/** A page with a back button, a large title and a list. */
@Composable
fun ListPage(
	title: String?,
	onBack: () -> Unit,
	state: LazyListState = rememberLazyListState(),
	titleStyle: TextStyle = MaterialTheme.typography.headlineLargeEmphasized,
	action: @Composable RowScope.() -> Unit = {},
	content: LazyListScope.() -> Unit,
) = Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surfaceContainer), Alignment.TopCenter) {
	LazyColumn(
		Modifier.fillMaxSize(),
		state,
		contentPadding = pagePadding(),
		verticalArrangement = Arrangement.spacedBy(ListItemDefaults.SegmentedGap),
		horizontalAlignment = Alignment.CenterHorizontally,
	) {
		item(key = "top") {
			Column(Modifier.fillMaxWidth()) {
				Row(Modifier.fillMaxWidth().heightIn(min = 56.dp), Arrangement.SpaceBetween, Alignment.CenterVertically) {
					BackButton(onBack)
					action()
				}
				if (title != null) Text(title, Modifier.padding(start = 8.dp, top = 8.dp, end = 8.dp, bottom = 22.dp).semantics { heading() }, style = titleStyle)
			}
		}
		content()
	}
}

/** System bars, keyboard, and margins that center the content on wide screens. */
@Composable
fun pagePadding(): PaddingValues {
	val insets = WindowInsets.safeDrawing.union(WindowInsets.ime).asPaddingValues()
	val side = (LocalWindowInfo.current.containerDpSize.width - contentWidth()) / 2
	return PaddingValues(side, insets.calculateTopPadding(), side, insets.calculateBottomPadding() + 24.dp)
}

@Composable
fun BackButton(onBack: () -> Unit) = RoundButton(R.drawable.arrow_back, stringResource(R.string.a11y_back), onClick = onBack)

@Composable
fun RoundButton(@DrawableRes icon: Int, label: String, modifier: Modifier = Modifier, onClick: () -> Unit) = FilledTonalIconButton(
	onClick, IconButtonDefaults.shapes(), modifier,
	colors = IconButtonDefaults.filledTonalIconButtonColors(MaterialTheme.colorScheme.surfaceContainerHighest, MaterialTheme.colorScheme.onSurfaceVariant),
) { Icon(painterResource(icon), label) }

@Composable
fun TopAction(label: String, onClick: () -> Unit) =
	FilledTonalButton(onClick, ButtonDefaults.shapes()) { Text(label) }

val GROUP_PADDING = PaddingValues(16.dp, 18.dp, 16.dp, 6.dp)

/** Title of a group of rows. */
@Composable
fun GroupLabel(text: String, modifier: Modifier = Modifier, padding: PaddingValues = GROUP_PADDING) = Text(
	text, modifier.fillMaxWidth().padding(padding).semantics { heading() },
	MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodyMedium,
)

@Composable
fun rowColors(): ListItemColors = ListItemDefaults.segmentedColors(containerColor = MaterialTheme.colorScheme.surfaceBright)

/** The state is only indicated by the switch, not by the color of the row. */
@Composable
fun SwitchRow(title: String, on: Boolean, index: Int, count: Int, summary: String? = null, onChange: (Boolean) -> Unit) = SegmentedListItem(
	checked = on, onCheckedChange = onChange, shapes = ListItemDefaults.segmentedShapes(index, count).let { it.copy(selectedShape = it.shape) },
	colors = rowColors().let {
		it.copy(selectedContainerColor = it.containerColor, selectedContentColor = it.contentColor, selectedSupportingContentColor = it.supportingContentColor)
	},
	trailingContent = { Switch(on, null) }, supportingContent = summary?.let { { Text(it) } },
) { Text(title) }

/** An icon within a line of text. */
@Composable
fun Warning(text: String) = Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
	// Scales with the line height of the text.
	Icon(painterResource(R.drawable.warning_f), null, Modifier.size(with(LocalDensity.current) { MaterialTheme.typography.bodyMedium.lineHeight.toDp() }), MaterialTheme.colorScheme.error)
	Text(text, color = MaterialTheme.colorScheme.error)
}

@Composable
fun Check() = Icon(painterResource(R.drawable.check), null)

/** Displayed instead of an empty list. */
@Composable
fun Nothing(@DrawableRes icon: Int, shape: FloatArray, title: String) = Column(
	Modifier.fillMaxWidth().padding(24.dp, 40.dp, 24.dp, 24.dp), horizontalAlignment = Alignment.CenterHorizontally,
) {
	val blob = remember { Blob(Shapes.circle, .7f) }
	val spec = MaterialTheme.motionScheme.slowSpatialSpec<Float>()
	val color = MaterialTheme.colorScheme.secondaryContainer
	LaunchedEffect(shape) { blob.to(shape, spec, .35f) }
	Box(contentAlignment = Alignment.Center) {
		Canvas(Modifier.size(148.dp)) { blob.draw(this, color, size.minDimension / 2.05f) }
		Icon(painterResource(icon), null, Modifier.size(56.dp), MaterialTheme.colorScheme.onSecondaryContainer)
	}
	Spacer(Modifier.height(20.dp))
	Centered(title, MaterialTheme.typography.titleLargeEmphasized, MaterialTheme.colorScheme.onSurface)
}

@Composable
fun Centered(text: String, style: TextStyle, modifier: Modifier = Modifier) = Centered(text, style, MaterialTheme.colorScheme.onSurfaceVariant, modifier)

@Composable
fun Centered(text: String, style: TextStyle, color: Color, modifier: Modifier = Modifier) = Text(
	text, modifier, color, textAlign = TextAlign.Center,
	style = style.copy(lineBreak = LineBreak.Heading),
)

/** Cache of app icons in the size in which they are displayed. */
class Icons(private val catalog: Catalog) {
	private val cache = LruCache<Pair<Int, Int>, ImageBitmap>(300)

	fun cached(app: App, size: Int): ImageBitmap? = cache[app.uid to size]

	suspend fun load(app: App, size: Int): ImageBitmap? = withContext(Dispatchers.IO) {
		runCatching { catalog.icon(app).toBitmap(size, size, Bitmap.Config.ARGB_8888).asImageBitmap() }.getOrNull()
	}?.also { cache.put(app.uid to size, it) }

	fun clear() = cache.evictAll()
}

val LocalIcons = compositionLocalOf<Icons> { error("no icons") }

/** The icon as displayed by the launcher. [stack] marks several components that share a UID. */
@Composable
fun AppIcon(app: App, modifier: Modifier = Modifier, size: Dp = 40.dp, stack: Boolean = app.shared) {
	val icons = LocalIcons.current
	val pixels = with(LocalDensity.current) { size.roundToPx() }
	// Reset when the row is reused for another app.
	val icon by key(app.uid, pixels) { produceState(icons.cached(app, pixels)) { if (value == null) value = icons.load(app, pixels) } }
	Box(modifier.size(size).alpha(if (app.disabled) .38f else 1f)) {
		icon?.let {
			val rise = if (stack) size / 10 else 0.dp
			if (stack) {
				Image(it, null, Modifier.offset(y = size * .09f).scale(.78f).alpha(.25f))
				Image(it, null, Modifier.scale(.9f).alpha(.5f))
			}
			Image(it, null, Modifier.offset(y = -rise))
		}
		if (app.clone) Box(
			Modifier.align(Alignment.BottomEnd).offset(3.dp, 3.dp).size(20.dp)
				.background(MaterialTheme.colorScheme.surfaceBright, CircleShape).padding(2.dp)
				.background(MaterialTheme.colorScheme.tertiary, CircleShape),
			Alignment.Center,
		) { Icon(painterResource(R.drawable.apps_f), null, Modifier.size(11.dp), MaterialTheme.colorScheme.onTertiary) }
	}
}
