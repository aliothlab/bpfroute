// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.animateScrollBy
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyItemScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ButtonGroupDefaults
import androidx.compose.material3.DropdownMenuGroup
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.DropdownMenuPopup
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FloatingToolbarDefaults
import androidx.compose.material3.HorizontalFloatingToolbar
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuDefaults
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.ToggleButton
import androidx.compose.material3.ToggleButtonDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.PointerEventTimeoutCancellationException
import androidx.compose.ui.input.pointer.changedToUp
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalLocale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.collapse
import androidx.compose.ui.semantics.expand
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.onLongClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.lerp
import androidx.compose.ui.util.lerp
import androidx.compose.ui.zIndex
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.core.App
import io.github.aliothlab.approuting.core.Order
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Sort
import io.github.aliothlab.approuting.core.Trouble
import io.github.aliothlab.approuting.core.match
import io.github.aliothlab.approuting.core.sorted
import java.time.Duration
import java.time.Instant
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

private val BAR = 48.dp
/** Below the search field: what the header covers, and what is left before the list. */
private val HEADER = 8.dp
private val HEADER_GAP = 6.dp
/** Chinese is set apart from Latin letters by a space. */
private val TOUCHING = Regex("([\\u4e00-\\u9fff])(?=[A-Za-z0-9])")

@Composable
fun AppsPage(ui: Ui) {
	val store = ui.store
	val list = rememberLazyListState()
	val scope = rememberCoroutineScope()
	val focus = LocalFocusManager.current
	val locale = LocalLocale.current.platformLocale
	val query = rememberTextFieldState()
	var system by rememberSaveable { mutableStateOf(false) }
	var disabled by rememberSaveable { mutableStateOf(false) }
	var picked by rememberSaveable { mutableStateOf<Set<Int>?>(null) }

	val text = query.text.toString().trim()
	val routes = store.routes
	// What matches a search is listed by name, and stays where it is when its route changes.
	val order = if (text.isEmpty()) store.order else Order(Sort.NAME)
	val sorted = remember(store.apps, routes, order, locale) { store.apps?.sorted(order, routes, locale) }
	// A system app that the user has just put back to the default does not vanish.
	val kept = remember(store.apps, store.ready) { HashSet<Int>() }
	// An app that begins to fail is marked where it stands, so that nothing moves by itself under the finger.
	val failing = remember(store.apps, store.ready, order) { store.troubles.keys }
	val sections = remember(sorted, text, system, disabled, failing, store.troubles) {
		val all = sorted.orEmpty()
		all.filter { routes.own(it) != null }.mapTo(kept, App::uid)
		val listed = all.filter { it.uid in store.troubles || if (it.disabled) disabled else !it.preinstalled || system || it.uid in kept }
		if (text.isNotEmpty()) listed.filter { it.match(text) != null }.ifEmpty { null }?.let { listOf(Section(null, it)) }.orEmpty()
		else {
			val (bad, rest) = listed.partition { it.uid in failing && it.uid in store.troubles && routes.effective(it) == Route.PROXY }
			buildList {
				if (bad.isNotEmpty()) add(Section(FAILING, bad))
				if (order.by == Sort.ROUTE) rest.groupBy(routes::own).forEach { (own, apps) -> add(Section(own ?: DEFAULT, apps)) }
				else if (rest.isNotEmpty()) add(Section(null, rest))
			}
		}
	}
	// Only the groups can be folded, and a search looks into all of them.
	fun folded(section: Section) = section.title != null && section.title.toString() in store.folded
	// What cannot be seen is not selected with the rest.
	val shown = remember(sections, store.folded) { sections.filterNot(::folded).flatMap(Section::apps) }

	// The title gives way to the search field as the list scrolls.
	val density = LocalDensity.current
	val titleHeight = with(density) { MaterialTheme.typography.headlineLargeEmphasized.lineHeight.toDp() }
	val travel = 68.dp + titleHeight + 20.dp - BAR
	val travelPixels = with(density) { travel.toPx() }
	var fieldPixels by remember { mutableIntStateOf(with(density) { 56.dp.roundToPx() }) }
	val field = with(density) { fieldPixels.toDp() }
	fun scrolled() = if (list.firstVisibleItemIndex > 0) travelPixels else list.firstVisibleItemScrollOffset.toFloat().coerceAtMost(travelPixels)
	LaunchedEffect(list, travelPixels) {
		// Also when the list has become too short to stay where it was.
		snapshotFlow { !list.isScrollInProgress && scrolled().let { it > 0 && it < travelPixels } }.collect { between ->
			val y = scrolled()
			if (between) list.animateScrollBy(if (y < travelPixels / 2 || !list.canScrollForward) -y else travelPixels - y)
		}
	}

	// The list stays where it is when a row leaves it for another place.
	DisposableEffect(sorted) {
		list.requestScrollToItem(list.firstVisibleItemIndex, list.firstVisibleItemScrollOffset)
		onDispose {}
	}

	val collapsed by remember(travelPixels) { derivedStateOf { scrolled() > travelPixels * .45f } }

	BackHandler(text.isNotEmpty()) {
		query.clearText()
		focus.clearFocus()
	}
	BackHandler(picked != null) { picked = null }

	// The heading of the group at the top stays below the search field until the next one pushes it away.
	val edge = with(density) { -HEADER_GAP.roundToPx() }
	val heads = remember(sections, store.folded) {
		var at = 2
		sections.filter { it.title != null }.map { section -> at to section.also { at += 1 + if (folded(it)) 0 else it.apps.size } }
	}
	val pinned by remember(heads, edge) {
		derivedStateOf {
			val first = list.layoutInfo.visibleItemsInfo.firstOrNull { it.offset + it.size > edge }
			first?.let { top -> heads.lastOrNull { (at) -> at < top.index || at == top.index && top.offset < edge } }
		}
	}

	fun fold(section: Section) {
		ui.tick()
		// What follows comes up to the heading, which does not move.
		if (pinned?.second?.title == section.title) list.requestScrollToItem(pinned!!.first, -edge)
		store.fold(section.title.toString())
	}

	Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surfaceContainer)) {
		val page = pagePadding()
		val top = page.calculateTopPadding()
		LazyColumn(
			Modifier.fillMaxSize().dragToPick(list, shown, picked, { ui.tick() }) { picked = it },
			list,
			contentPadding = PaddingValues(
				start = page.calculateLeftPadding(LayoutDirection.Ltr), end = page.calculateRightPadding(LayoutDirection.Ltr),
				top = top + BAR + field + HEADER + HEADER_GAP, bottom = page.calculateBottomPadding() + 80.dp,
			),
			verticalArrangement = Arrangement.spacedBy(ListItemDefaults.SegmentedGap),
		) {
			item(key = "title") {
				Column {
					Spacer(Modifier.height(travel))
					if (store.blind) ListCard(Modifier.padding(bottom = 12.dp)) { scope.launch { ui.list(settings = true) } }
					if (text.isEmpty()) DefaultRoute(routes.default) { ui.change(emptySet(), it) }
				}
			}
			if (text.isEmpty() && sections.isNotEmpty()) item("sort") {
				SortControl(order, Modifier.moving(this)) {
					ui.tick()
					store.sort(it)
				}
			}
			for (section in sections) {
				if (section.title != null) item("section ${section.title}") {
					Heading(title(section.title, routes.default), section.apps.size, folded(section), Modifier.moving(this)) { fold(section) }
				}
				if (!folded(section)) itemsIndexed(section.apps, { _, app -> app.uid }) { i, app ->
					val own = routes.own(app)
					AppRow(
						app, own, section.title != null, store.troubles[app.uid], text, order.by == Sort.INSTALLED,
						i, section.apps.size, picked?.contains(app.uid), Modifier.moving(this),
						onPick = { picked = picked.orEmpty() + app.uid },
					) {
						val now = picked
						if (now == null) {
							focus.clearFocus()
							ui.overlay = Overlay.RouteOf(setOf(app.uid))
						} else {
							ui.tick()
							picked = if (app.uid in now) now - app.uid else now + app.uid
						}
					}
				}
			}
			if (sorted != null && shown.isEmpty()) item(key = "none") {
				if (text.isEmpty()) Nothing(R.drawable.apps_f, Shapes.cookie6, stringResource(R.string.no_apps))
				else Column(horizontalAlignment = Alignment.CenterHorizontally) {
					Nothing(R.drawable.search, Shapes.burst, stringResource(R.string.no_match, text))
					val hidden = sorted.filter { it.match(text) != null }
					if (hidden.any { !it.disabled }) FilledTonalButton({ system = true }, ButtonDefaults.shapes()) { Text(stringResource(R.string.show_system)) }
					if (hidden.any(App::disabled)) FilledTonalButton({ disabled = true }, ButtonDefaults.shapes()) { Text(stringResource(R.string.show_disabled)) }
				}
			}
		}

		pinned?.let { (at, section) ->
			Heading(
				title(section.title!!, routes.default), section.apps.size, folded(section),
				Modifier.align(Alignment.TopCenter).padding(start = page.calculateLeftPadding(LayoutDirection.Ltr), end = page.calculateRightPadding(LayoutDirection.Ltr), top = top + BAR + field + HEADER)
					.graphicsLayer {
						val next = heads.find { it.first > at }?.let { (index) -> list.layoutInfo.visibleItemsInfo.find { it.index == index } }
						translationY = if (next == null) 0f else (next.offset - edge - size.height).coerceAtMost(0f)
					}.background(MaterialTheme.colorScheme.surfaceContainer),
			) { fold(section) }
		}

		// The header: covers the list above the search field.
		val y = { scrolled() }
		Box(
			Modifier.fillMaxWidth().height(top + travel + BAR + field + HEADER)
				.graphicsLayer { translationY = -y() }.background(MaterialTheme.colorScheme.surfaceContainer),
		)
		Box(Modifier.align(Alignment.TopCenter).widthIn(max = MAX_WIDTH).fillMaxWidth().padding(top = top)) {
			val count = picked?.let { pluralStringResource(R.plurals.app_count, it.size, it.size) }
			Text(
				count ?: stringResource(R.string.apps_title),
				Modifier.padding(start = 24.dp, end = 24.dp, top = 64.dp).graphicsLayer {
					val p = y() / travelPixels
					alpha = (1 - p * 2.2f).coerceAtLeast(0f)
					translationY = -y() * .6f
				}.semantics { heading() },
				maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.headlineLargeEmphasized,
			)
			SearchField(
				query,
				Modifier.onSizeChanged { fieldPixels = it.height }.graphicsLayer {
					translationY = travel.toPx() + BAR.toPx() - y()
					alpha = if (picked != null && collapsed) 0f else 1f
				},
				{ if (travelPixels == 0f) 0f else ((y() / travelPixels - .3f) / .45f).coerceIn(0f, 1f).let { it * it * (3 - 2 * it) } },
				enabled = picked == null || !collapsed,
			) { scope.launch { list.animateScrollBy(travelPixels - scrolled()) } }
			if (picked == null) {
				Box(Modifier.align(Alignment.TopStart).padding(start = 16.dp, top = 8.dp)) { BackButton(ui::back) }
				Box(Modifier.align(Alignment.TopEnd).padding(end = 16.dp, top = 8.dp)) {
					Menu(system, { system = it }, disabled.takeIf { sorted.orEmpty().any(App::disabled) }, { disabled = it }, { picked = emptySet() }, { ui.open(Page.CurrentRules()) })
				}
			} else {
				PickBar(count.orEmpty(), { (y() / travelPixels * 2 - 1).coerceIn(0f, 1f) }, { picked = null }, {
					val all = shown.mapTo(HashSet(), App::uid)
					picked = picked?.let { if (it.containsAll(all)) it - all else it + all }
					ui.tick()
				}, {
					val all = shown.mapTo(HashSet(), App::uid)
					picked = picked?.let { it - all + (all - it) }
					ui.tick()
				})
			}
		}
		Toolbar(picked, Modifier.align(Alignment.BottomCenter).padding(bottom = page.calculateBottomPadding() - 8.dp)) {
			ui.overlay = Overlay.RouteOf(it)
		}
	}

	// A changed selection has been dealt with.
	LaunchedEffect(Unit) {
		var old = store.routes
		snapshotFlow { store.routes }.collect { new ->
			if (new != old) picked = null
			old = new
		}
	}
}

/** Why apps are missing here, and what to do about it. */
@Composable
private fun ListCard(modifier: Modifier, onAllow: () -> Unit) = Row(
	modifier.fillMaxWidth().background(MaterialTheme.colorScheme.errorContainer, MaterialTheme.shapes.large).padding(16.dp),
	Arrangement.spacedBy(16.dp),
) {
	val color = MaterialTheme.colorScheme.onErrorContainer
	Icon(painterResource(R.drawable.warning_f), null, tint = color)
	Column {
		Text(stringResource(R.string.list_denied), color = color, style = MaterialTheme.typography.titleMediumEmphasized)
		Text(stringResource(R.string.list_denied_body), Modifier.padding(top = 4.dp, bottom = 12.dp), color, style = MaterialTheme.typography.bodyMedium)
		Button(onAllow, ButtonDefaults.shapes(), colors = ButtonDefaults.buttonColors(MaterialTheme.colorScheme.error, MaterialTheme.colorScheme.onError)) { Text(stringResource(R.string.list_allow)) }
	}
}

/** Rows that stand together. [title] is a [Route], [DEFAULT], [FAILING], or null when they have nothing in common. */
private data class Section(val title: Any?, val apps: List<App>)

private const val DEFAULT = "default"
private const val FAILING = "failing"

@Composable
private fun title(of: Any, default: Route) = when (of) {
	is Route -> stringResource(of.label)
	DEFAULT -> stringResource(R.string.route_default_is, stringResource(default.label))
	else -> stringResource(R.string.trouble_title)
}

@Composable
private fun Modifier.moving(item: LazyItemScope) = with(item) {
	animateItem(MaterialTheme.motionScheme.defaultEffectsSpec(), MaterialTheme.motionScheme.defaultSpatialSpec(), MaterialTheme.motionScheme.fastEffectsSpec())
}

/** Where the apps below go and how many they are. Folds them away, or shows them again. */
@Composable
private fun Heading(text: String, count: Int, folded: Boolean, modifier: Modifier, onClick: () -> Unit) = Row(
	modifier.fillMaxWidth().clip(MaterialTheme.shapes.large).clickable(role = Role.Button, onClick = onClick).semantics {
		heading()
		if (folded) expand { onClick(); true } else collapse { onClick(); true }
	}.heightIn(min = 52.dp).padding(start = 16.dp, end = 14.dp, top = 14.dp, bottom = 6.dp),
	Arrangement.spacedBy(8.dp), Alignment.CenterVertically,
) {
	val turn by animateFloatAsState(if (folded) 0f else 180f, MaterialTheme.motionScheme.defaultSpatialSpec(), label = "fold")
	Text(text, Modifier.weight(1f), MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodyMediumEmphasized)
	Text(pluralStringResource(R.plurals.app_count, count, count), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
	Icon(painterResource(R.drawable.keyboard_arrow_down), null, Modifier.graphicsLayer { rotationZ = turn }, MaterialTheme.colorScheme.onSurfaceVariant)
}

/** What the list is sorted by, and an arrow that turns it round. */
@Composable
private fun SortControl(order: Order, modifier: Modifier, onSort: (Order) -> Unit) = Row(modifier.padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
	var open by remember { mutableStateOf(false) }
	Box {
		TextButton({ open = true }, ButtonDefaults.shapes(), contentPadding = PaddingValues(start = 16.dp, end = 8.dp)) { Text(stringResource(order.by.label)) }
		DropdownMenuPopup(open, { open = false }) {
			DropdownMenuGroup(MenuDefaults.groupShape(0, 1)) {
				Sort.entries.forEachIndexed { i, sort ->
					MenuItem(sort.label, i, Sort.entries.size, order.by == sort, Role.RadioButton) {
						open = false
						if (order.by != sort) onSort(Order(sort))
					}
				}
			}
		}
	}
	val turn by animateFloatAsState(if (order.ascending) 0f else 180f, MaterialTheme.motionScheme.defaultSpatialSpec(), label = "turn")
	val state = stringResource(if (order.ascending) R.string.a11y_ascending else R.string.a11y_descending)
	IconButton({ onSort(order.copy(reversed = !order.reversed)) }, IconButtonDefaults.shapes(), Modifier.semantics { stateDescription = state }) {
		Icon(painterResource(R.drawable.arrow_upward), stringResource(R.string.sort_reverse), Modifier.size(20.dp).graphicsLayer { rotationZ = turn }, MaterialTheme.colorScheme.primary)
	}
}

private val Sort.label
	get() = when (this) {
		Sort.ROUTE -> R.string.sort_route
		Sort.NAME -> R.string.sort_name
		Sort.INSTALLED -> R.string.sort_installed
	}

@Composable
private fun DefaultRoute(chosen: Route, onChoose: (Route) -> Unit) = Column {
	Text(
		stringResource(R.string.default_route), Modifier.padding(start = 16.dp, end = 16.dp, bottom = 6.dp),
		MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium,
	)
	Row(Modifier.height(IntrinsicSize.Min), Arrangement.spacedBy(ButtonGroupDefaults.ConnectedSpaceBetween)) {
		for (route in listOf(Route.PROXY, Route.DIRECT)) ToggleButton(
			chosen == route, { onChoose(route) }, Modifier.weight(1f).fillMaxHeight().semantics { role = Role.RadioButton },
			shapes = if (route == Route.PROXY) ButtonGroupDefaults.connectedLeadingButtonShapes() else ButtonGroupDefaults.connectedTrailingButtonShapes(),
			colors = ToggleButtonDefaults.colors(containerColor = MaterialTheme.colorScheme.surfaceContainerHighest),
		) { Text(stringResource(route.label), textAlign = TextAlign.Center) }
	}
}

/** [told]: the heading above says where the app goes, so the row does not. */
@Composable
private fun AppRow(
	app: App, own: Route?, told: Boolean, trouble: Trouble?, query: String, dated: Boolean, index: Int, count: Int, picked: Boolean?,
	modifier: Modifier, onPick: () -> Unit, onClick: () -> Unit,
) {
	val shapes = ListItemDefaults.segmentedShapes(index, count)
	val check by animateFloatAsState(if (picked == true) 1f else 0f, MaterialTheme.motionScheme.fastSpatialSpec(), label = "check")
	val hit = if (query.isEmpty()) null else app.match(query)
	val summary = when {
		hit != null && hit != app.label -> stringResource(R.string.app_match, hit)
		app.shared -> {
			val names = app.members.map { it.label }.distinct().filter { it != app.label }.take(8)
			if (names.isEmpty()) null else stringResource(R.string.app_components, names.joinToString(stringResource(R.string.list_sep))).replace(TOUCHING, "$1 ")
		}
		app.clone -> stringResource(R.string.app_cloned)
		dated -> installed(app)
		else -> null
	}.let { if (app.disabled) listOfNotNull(stringResource(R.string.app_disabled), it).joinToString(" · ") else it }
	val leading = @Composable { AppMark(app, check) }
	val supporting: @Composable (() -> Unit)? = when {
		trouble != null -> { { Warning(pluralStringResource(R.plurals.trouble_count, trouble.count, trouble.count)) } }
		summary != null -> { { Text(summary, maxLines = 1, overflow = TextOverflow.Ellipsis) } }
		else -> null
	}
	val trailing: @Composable (() -> Unit)? = if (told) null else ({
		Text(
			stringResource(own?.label ?: R.string.route_default),
			color = when {
				picked == true -> Color.Unspecified
				own == null -> MaterialTheme.colorScheme.onSurfaceVariant
				own == Route.PROXY -> MaterialTheme.colorScheme.primary
				// Red is for what went wrong, not for what the user chose.
				else -> MaterialTheme.colorScheme.onSurface
			},
			style = if (own == null) MaterialTheme.typography.bodyMedium else MaterialTheme.typography.bodyMediumEmphasized,
		)
	})
	val content = @Composable { Text(marked(app.label, query)) }
	val pick = stringResource(R.string.select_multiple)
	val row = modifier.fillMaxWidth()
	if (picked == null) SegmentedListItem(
		onClick, shapes,
		row.semantics {
			onLongClick(pick) {
				onPick()
				true
			}
		},
		leadingContent = leading, trailingContent = trailing, supportingContent = supporting, colors = rowColors(), content = content,
	) else SegmentedListItem(
		checked = picked, onCheckedChange = { onClick() }, shapes = shapes, modifier = row, leadingContent = leading, trailingContent = trailing, supportingContent = supporting, colors = rowColors(), content = content,
	)
}

/** The icon, which turns into a check mark as [check] goes from 0 to 1. */
@Composable
private fun AppMark(app: App, check: Float) = Box(Modifier.size(40.dp), Alignment.Center) {
	if (check < 1f) AppIcon(app, Modifier.graphicsLayer {
		alpha = 1 - check.coerceIn(0f, 1f)
		scaleX = 1 - check * .5f
		scaleY = scaleX
	})
	if (check > 0f) {
		val blob = remember { Blob(Shapes.cookie9) }
		val color = MaterialTheme.colorScheme.primary
		Box(
			Modifier.size(40.dp).graphicsLayer {
				alpha = check.coerceIn(0f, 1f)
				scaleX = lerp(.4f, 1f, check)
				scaleY = scaleX
				rotationZ = -60 * (1 - check)
			},
			Alignment.Center,
		) {
			Canvas(Modifier.size(40.dp)) { blob.draw(this, color, 19.dp.toPx()) }
			Icon(painterResource(R.drawable.check), null, tint = MaterialTheme.colorScheme.onPrimary)
		}
	}
}

@Composable
private fun installed(app: App): String? {
	if (app.installed == null) return null
	if (app.installed == 0L) return stringResource(R.string.app_preinstalled)
	val days = Duration.between(Instant.ofEpochMilli(app.installed), Instant.now()).toDays().toInt().coerceAtLeast(0)
	return if (days == 0) stringResource(R.string.app_installed_today) else pluralStringResource(R.plurals.app_installed_days, days, days)
}

@Composable
private fun marked(label: String, query: String): AnnotatedString {
	val at = if (query.isEmpty()) -1 else label.indexOf(query, ignoreCase = true)
	if (at < 0) return AnnotatedString(label)
	val style = SpanStyle(MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
	return buildAnnotatedString {
		append(label.substring(0, at))
		withStyle(style) { append(label.substring(at, at + query.length)) }
		append(label.substring(at + query.length))
	}
}

/** [narrow] is 1 when the field sits between the two buttons of the top bar. */
@Composable
private fun SearchField(query: TextFieldState, modifier: Modifier, narrow: () -> Float, enabled: Boolean, onFocus: () -> Unit) {
	val label = stringResource(R.string.search_apps)
	val focus = LocalFocusManager.current
	TextField(
		query,
		modifier.padding(horizontal = lerp(16.dp, 68.dp, narrow())).fillMaxWidth().onFocusChanged { if (it.isFocused) onFocus() },
		enabled,
		placeholder = { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
		leadingIcon = { Icon(painterResource(R.drawable.search), null) },
		trailingIcon = if (query.text.isEmpty()) null else {
			{ IconButton({ query.clearText() }, IconButtonDefaults.shapes()) { Icon(painterResource(R.drawable.close), stringResource(R.string.clear)) } }
		},
		keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Search),
		onKeyboardAction = { focus.clearFocus() },
		lineLimits = TextFieldLineLimits.SingleLine,
		shape = CircleShape,
		colors = TextFieldDefaults.colors(
			focusedContainerColor = MaterialTheme.colorScheme.surfaceBright, unfocusedContainerColor = MaterialTheme.colorScheme.surfaceBright,
			disabledContainerColor = MaterialTheme.colorScheme.surfaceBright, focusedIndicatorColor = Color.Transparent,
			unfocusedIndicatorColor = Color.Transparent, disabledIndicatorColor = Color.Transparent,
		),
	)
}

@Composable
private fun PickBar(count: String, shown: () -> Float, onClose: () -> Unit, onAll: () -> Unit, onInvert: () -> Unit) = Row(
	Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 8.dp), Arrangement.spacedBy(4.dp), Alignment.CenterVertically,
) {
	RoundButton(R.drawable.close, stringResource(R.string.a11y_close_select), onClick = onClose)
	Text(
		count, Modifier.weight(1f).padding(start = 8.dp).graphicsLayer { alpha = shown() },
		maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.titleMediumEmphasized,
	)
	TextButton(onAll, ButtonDefaults.shapes()) { Text(stringResource(R.string.select_all)) }
	TextButton(onInvert, ButtonDefaults.shapes()) { Text(stringResource(R.string.select_invert)) }
}

@Composable
private fun Menu(system: Boolean, onSystem: (Boolean) -> Unit, disabled: Boolean?, onDisabled: (Boolean) -> Unit, onPick: () -> Unit, onRules: () -> Unit) {
	var open by remember { mutableStateOf(false) }
	Box {
		RoundButton(R.drawable.more_vert, stringResource(R.string.a11y_more)) { open = true }
		DropdownMenuPopup(open, { open = false }) {
			fun choose(action: () -> Unit) {
				open = false
				action()
			}
			DropdownMenuGroup(MenuDefaults.groupShape(0, 1)) {
				val items = if (disabled == null) 3 else 4
				MenuItem(if (system) R.string.hide_system else R.string.show_system, 0, items) { choose { onSystem(!system) } }
				if (disabled != null) MenuItem(if (disabled) R.string.hide_disabled else R.string.show_disabled, 1, items) { choose { onDisabled(!disabled) } }
				MenuItem(R.string.select_multiple, items - 2, items) { choose(onPick) }
				MenuItem(R.string.rules_view, items - 1, items) { choose(onRules) }
			}
		}
	}
}

/** [chosen] is null for an item that does something instead of being on or off. */
@Composable
private fun MenuItem(label: Int, index: Int, count: Int, chosen: Boolean? = null, kind: Role = Role.Button, onClick: () -> Unit) {
	val shapes = MenuDefaults.itemShape(index, count)
	val color = if (chosen == true) MaterialTheme.colorScheme.onTertiaryContainer else MaterialTheme.colorScheme.onSurface
	DropdownMenuItem(
		onClick, { Text(stringResource(label)) }, if (chosen == true) shapes.selectedShape else shapes.shape,
		Modifier.semantics {
			role = kind
			if (chosen != null) toggleableState = ToggleableState(chosen)
		}.then(if (chosen == true) Modifier.background(MaterialTheme.colorScheme.tertiaryContainer, shapes.selectedShape) else Modifier),
		leadingIcon = chosen?.let { { Box(Modifier.size(MenuDefaults.LeadingIconSize)) { if (it) Check() } } },
		colors = MenuDefaults.itemColors(textColor = color, leadingIconColor = color),
	)
}

@Composable
private fun Toolbar(picked: Set<Int>?, modifier: Modifier, onChange: (Set<Int>) -> Unit) = AnimatedVisibility(
	picked != null, modifier.zIndex(1f),
	enter = slideInVertically(MaterialTheme.motionScheme.defaultSpatialSpec()) { it * 2 } + fadeIn(MaterialTheme.motionScheme.fastEffectsSpec()),
	exit = slideOutVertically(MaterialTheme.motionScheme.fastSpatialSpec()) { it * 2 } + fadeOut(MaterialTheme.motionScheme.fastEffectsSpec()),
) {
	HorizontalFloatingToolbar(true, colors = FloatingToolbarDefaults.vibrantFloatingToolbarColors()) {
		Button({ picked?.let(onChange) }, ButtonDefaults.shapes(), enabled = !picked.isNullOrEmpty()) { Text(stringResource(R.string.change)) }
	}
}

/**
 * A long press starts selecting, and dragging on from there selects everything in between. The list
 * scrolls when the finger comes near its edges.
 */
@Composable
private fun Modifier.dragToPick(list: LazyListState, apps: List<App>, picked: Set<Int>?, onTick: () -> Unit, onPick: (Set<Int>) -> Unit): Modifier {
	val scope = rememberCoroutineScope()
	val now by rememberUpdatedState(apps)
	val chosen by rememberUpdatedState(picked)
	fun at(y: Float) = list.layoutInfo.let { info ->
		info.visibleItemsInfo.find { it.key is Int && y.toInt() + info.viewportStartOffset in it.offset..(it.offset + it.size) }?.key as Int?
	}
	return pointerInput(list) {
		awaitEachGesture {
			val down = awaitFirstDown(false, PointerEventPass.Initial)
			try {
				withTimeout(viewConfiguration.longPressTimeoutMillis) {
					while (true) {
						val e = awaitPointerEvent(PointerEventPass.Final)
						if (e.changes.any { it.changedToUp() || !it.pressed || (it.position - down.position).getDistance() > viewConfiguration.touchSlop }) return@withTimeout null
					}
					@Suppress("UNREACHABLE_CODE") null
				}
				return@awaitEachGesture
			} catch (_: PointerEventTimeoutCancellationException) {
			}
			val from = at(down.position.y) ?: return@awaitEachGesture
			val base = chosen.orEmpty() + from
			onPick(base)
			onTick()
			var y = down.position.y
			fun drag() {
				val order = now.map(App::uid)
				val a = order.indexOf(from)
				val b = order.indexOf(at(y) ?: return)
				if (a < 0 || b < 0) return
				val new = base + order.subList(minOf(a, b), maxOf(a, b) + 1)
				if (new != chosen) {
					onPick(new)
					onTick()
				}
			}
			fun speed() = if (y > size.height * .88f) 7.dp.toPx() else if (y < size.height * .22f) -7.dp.toPx() else 0f
			var scroll: Job? = null
			try {
				do {
					val e = awaitPointerEvent(PointerEventPass.Initial)
					val change = e.changes.find { it.id == down.id }
					if (change != null) {
						y = change.position.y
						drag()
						if (speed() != 0f && scroll?.isActive != true) scroll = scope.launch {
							while (speed() != 0f && list.scrollBy(speed()) != 0f) {
								drag()
								withFrameNanos {}
							}
						}
					}
					e.changes.forEach { it.consume() }
				} while (change != null && change.pressed)
			} finally {
				scroll?.cancel()
			}
		}
	}
}
