// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLocale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.core.App
import io.github.aliothlab.approuting.core.Home
import io.github.aliothlab.approuting.core.Look
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Remedy
import io.github.aliothlab.approuting.core.Order
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Sort
import io.github.aliothlab.approuting.core.Step
import io.github.aliothlab.approuting.core.sorted
import kotlin.math.PI
import kotlin.math.roundToInt
import kotlinx.coroutines.launch

@Composable
fun HomePage(ui: Ui) {
	val store = ui.store
	val home = store.home
	val scroll = rememberScrollState()
	val shake = remember { Animatable(0f) }
	fun remedy(remedy: Remedy) = when (remedy) {
		Remedy.SERVER -> ui.open(Page.ServerForm())
		Remedy.RETRY -> store.retry()
		Remedy.RESUME, Remedy.RECONNECT -> ui.turn(true)
		Remedy.INSTALL, Remedy.REINSTALL -> ui.attempt(store::install)
		Remedy.RESTORE -> ui.attempt(store::restore)
		Remedy.RESTART -> ui.attempt(store::restart)
		Remedy.LOCAL -> ui.scope.launch { if (ui.local()) store.retry() }.let {}
	}
	fun tap() {
		if (store.problem == Problem.ROOT) {
			ui.refuse(Problem.ROOT)
			ui.scope.launch { for (x in listOf(-8f, 8f, 0f)) shake.animateTo(x) }
		} else if (home.remedy == Remedy.RESUME) {
			ui.turn(true)
		} else {
			ui.confirm()
			ui.turn(!store.running)
		}
	}
	Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surfaceContainer), Alignment.TopCenter) {
		Column(Modifier.fillMaxSize().verticalScroll(scroll).padding(pagePadding()), horizontalAlignment = Alignment.CenterHorizontally) {
			Row(Modifier.fillMaxWidth().heightIn(min = 56.dp), Arrangement.End, Alignment.CenterVertically) {
				RoundButton(R.drawable.settings, stringResource(R.string.settings_title)) { ui.open(Page.Settings) }
			}
			MainSwitch(home.look, store.running, store.step == null, scroll, Modifier.offset { IntOffset(shake.value.dp.roundToPx(), 0) }, ::tap)
			StatusText(home, ::remedy)
			when (store.step) {
				Step.MODE -> Column(verticalArrangement = Arrangement.spacedBy(ListItemDefaults.SegmentedGap)) { ModeRows(ui) {} }
				Step.LOADING -> {}
				Step.SERVER -> {
					AddServer(ui)
					if (store.problem == null) Cards(ui, Modifier.padding(top = 24.dp))
				}
				null -> Cards(ui)
			}
		}
	}
}

/** The main switch: two shapes, whose form and color indicate the state. */
@Composable
private fun MainSwitch(look: Look, on: Boolean, enabled: Boolean, scroll: ScrollState, modifier: Modifier, onTap: () -> Unit) {
	val colors = MaterialTheme.colorScheme
	val motion = MaterialTheme.motionScheme
	val slow = motion.slowSpatialSpec<Float>()
	val fast = motion.fastSpatialSpec<Float>()
	val front = remember { Blob(Shapes.circle) }
	val back = remember { Blob(Shapes.circle, .7f) }
	LaunchedEffect(look) {
		val step = if (look == Look.OFFLINE) PI.toFloat() / 2 else 2 * PI.toFloat() / 9
		val rest = (front.rotation / step).roundToInt() * step
		when (look) {
			Look.ON -> {
				launch { back.to(Shapes.cookie12, fast, back.rotation + PI.toFloat() / 3) }
				front.to(Shapes.cookie9, slow, rest)
			}
			Look.WAIT -> {
				launch { back.to(Shapes.circle, slow, scale = .72f) }
				front.loop(slow)
			}
			else -> {
				launch { back.to(Shapes.circle, slow, scale = .7f) }
				when (look) {
					Look.OFFLINE -> front.to(Shapes.cookie4, slow, rest, .88f)
					Look.ERROR -> front.to(Shapes.burst, slow, rest)
					else -> front.to(Shapes.circle, slow, rest)
				}
			}
		}
	}
	val inner by animateColorAsState(
		when (look) {
			Look.ON -> colors.primary
			Look.WAIT -> colors.primaryContainer
			Look.ERROR -> colors.errorContainer
			else -> colors.surfaceContainerHighest
		}, motion.slowEffectsSpec(), "inner",
	)
	val outer by animateColorAsState(
		if (look != Look.ON) colors.surfaceContainer else if (isSystemInDarkTheme()) colors.secondaryContainer else colors.primaryContainer,
		motion.slowEffectsSpec(), "outer",
	)
	val symbol by animateColorAsState(
		when (look) {
			Look.ON -> colors.onPrimary
			Look.WAIT -> colors.onPrimaryContainer
			Look.ERROR -> colors.onErrorContainer
			else -> colors.onSurfaceVariant
		}, motion.slowEffectsSpec(), "symbol",
	)
	val touch = remember { MutableInteractionSource() }
	val pressed by touch.collectIsPressedAsState()
	val size by animateFloatAsState(if (pressed) .93f else 1f, fast, label = "press")
	val name = stringResource(R.string.app_name)
	Box(
		modifier.padding(top = 4.dp).size(248.dp).scale(size)
			.toggleable(on, touch, null, enabled, Role.Switch) { onTap() }.semantics { contentDescription = name },
		Alignment.Center,
	) {
		Canvas(Modifier.fillMaxSize()) {
			val turn = if (look == Look.ON) scroll.value / density * .25f * PI.toFloat() / 180 else 0f
			back.draw(this, outer, 118.dp.toPx(), turn)
			front.draw(this, inner, 92.dp.toPx())
		}
		Icon(painterResource(R.drawable.power_settings_new), null, Modifier.size(72.dp), symbol)
	}
}

@Composable
private fun StatusText(home: Home, onRemedy: (Remedy) -> Unit) {
	val motion = MaterialTheme.motionScheme
	val density = LocalDensity.current
	AnimatedContent(
		home.copy(look = Look.OFF), Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
		transitionSpec = {
			(fadeIn(motion.defaultEffectsSpec()) + slideInVertically(motion.defaultSpatialSpec()) { with(density) { 16.dp.roundToPx() } }) togetherWith
				(fadeOut(motion.fastEffectsSpec()) + slideOutVertically(motion.fastSpatialSpec()) { with(density) { -12.dp.roundToPx() } })
		},
		contentAlignment = Alignment.TopCenter, label = "status",
	) { now ->
		Column(Modifier.fillMaxWidth().padding(16.dp, 10.dp, 16.dp, 22.dp), horizontalAlignment = Alignment.CenterHorizontally) {
			Centered(stringResource(now.title), MaterialTheme.typography.displaySmallEmphasized, MaterialTheme.colorScheme.onSurface, Modifier.semantics { heading() })
			(now.failure?.reason() ?: now.body?.let { stringResource(it) })?.let { Centered(it, MaterialTheme.typography.bodyLarge, Modifier.padding(top = 4.dp)) }
			now.remedy?.let {
				FilledTonalButton({ onRemedy(it) }, ButtonDefaults.shapes(), Modifier.padding(top = 16.dp)) { Text(stringResource(it.label)) }
			}
		}
	}
}

@Composable
private fun AddServer(ui: Ui) = Column(Modifier.fillMaxWidth().padding(horizontal = 8.dp), Arrangement.spacedBy(8.dp)) {
	val size = ButtonDefaults.MediumContainerHeight
	val import = rememberImport(ui) { ui.open(Page.ServerForm(paste = true)) }
	Button(import, ButtonDefaults.shapesFor(size), Modifier.fillMaxWidth().heightIn(size), contentPadding = ButtonDefaults.contentPaddingFor(size)) {
		Text(stringResource(R.string.server_import), style = ButtonDefaults.textStyleFor(size))
	}
	FilledTonalButton(
		{ ui.open(Page.ServerForm()) }, ButtonDefaults.shapesFor(size), Modifier.fillMaxWidth().heightIn(size), contentPadding = ButtonDefaults.contentPaddingFor(size),
	) { Text(stringResource(R.string.server_manual), style = ButtonDefaults.textStyleFor(size)) }
}

@Composable
private fun Cards(ui: Ui, modifier: Modifier = Modifier) = Column(modifier.fillMaxWidth(), Arrangement.spacedBy(ListItemDefaults.SegmentedGap)) {
	val store = ui.store
	val routes = store.routes
	val locale = LocalLocale.current.platformLocale
	val groups = remember(store.apps, routes, locale) {
		store.apps.orEmpty().filterNot(App::disabled).sorted(Order(Sort.NAME), routes, locale).groupBy(routes::own)
	}
	val special = listOf(Route.DIRECT, Route.PROXY, Route.LAN, Route.BLOCK, Route.OFFLINE).filter { it != routes.default && it in groups }
	val server = store.configured
	val failing = store.apps.orEmpty().count { it.uid in store.troubles }
	SegmentedListItem(
		onClick = { ui.open(Page.Apps) },
		shapes = ListItemDefaults.segmentedShapes(0, if (server == null) 1 else 2),
		colors = rowColors(),
		supportingContent = {
			Column {
				Text(stringResource(if (special.isEmpty() && (store.apps != null || routes.apps.isEmpty())) R.string.all_apps_is else R.string.default_is, stringResource(routes.default.label)))
				if (store.blind) {
					Spacer(Modifier.height(4.dp))
					Warning(stringResource(R.string.list_denied))
				}
				if (failing > 0) {
					Spacer(Modifier.height(4.dp))
					Warning(pluralStringResource(R.plurals.trouble_apps, failing, failing))
				}
				for (route in special) {
					Text(stringResource(route.label), Modifier.padding(top = 14.dp, bottom = 6.dp))
					Strip(groups.getValue(route))
				}
			}
		},
	) { Text(stringResource(R.string.apps_title)) }
	if (server == null) return@Column
	SegmentedListItem({ ui.open(Page.Activity) }, ListItemDefaults.segmentedShapes(1, 2), colors = rowColors()) { Text(stringResource(R.string.activity_title)) }
	Spacer(Modifier.height(12.dp))
	SegmentedListItem(
		{ ui.open(Page.ServerForm()) }, ListItemDefaults.segmentedShapes(0, 1), colors = rowColors(),
		supportingContent = { Text(server.host) },
	) { Text(stringResource(R.string.server_title)) }
}

/** Limited to the number of icons that fit on one line. */
@Composable
private fun Strip(apps: List<App>) {
	val fits = ((contentWidth() - 32.dp + 8.dp) / 48.dp).toInt().coerceAtLeast(2)
	val shown = if (apps.size > fits) fits - 1 else apps.size
	Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
		for (app in apps.take(shown)) AppIcon(app, stack = false)
		val rest = apps.size - shown
		if (rest > 0) {
			val label = pluralStringResource(R.plurals.a11y_more_apps, rest, rest)
			Box(Modifier.size(40.dp).background(MaterialTheme.colorScheme.secondaryContainer, CircleShape).semantics { contentDescription = label }, Alignment.Center) {
				Text("+$rest", color = MaterialTheme.colorScheme.onSecondaryContainer, style = MaterialTheme.typography.labelMediumEmphasized, maxLines = 1)
			}
		}
	}
}
