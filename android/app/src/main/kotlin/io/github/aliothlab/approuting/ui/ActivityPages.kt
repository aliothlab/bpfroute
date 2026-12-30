// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.content.ClipData
import android.text.format.DateFormat
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Text
import androidx.compose.material3.ToggleButton
import androidx.compose.material3.ToggleButtonDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLocale
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.core.App
import io.github.aliothlab.approuting.core.Connection
import io.github.aliothlab.approuting.core.FIRST_APP
import io.github.aliothlab.approuting.core.Guard
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.PER_USER
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Why
import io.github.aliothlab.approuting.core.hosts
import io.github.aliothlab.approuting.data.Store
import java.io.Serializable
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** [app] is null for apps that have been uninstalled, and for system components that are not apps. */
private data class User(val uid: Int, val app: App?, val connections: List<Connection>)

/**
 * How a connection is related to an app: created [by] another app on its behalf, created by it on behalf of [whose], or
 * its own. [process] is set if several apps share the UID.
 */
data class Source(val by: Int? = null, val whose: Int? = null, val process: String? = null) : Serializable

private const val DNS = "DNS"

/** All system components that are not apps are displayed as one entry with this UID. */
private const val SYSTEM = 0

/** The owner could not be determined. */
private const val NOBODY = -1

private fun Store.user(uid: Int) = app(uid)?.uid ?: if (uid != NOBODY && uid % PER_USER < FIRST_APP) SYSTEM else uid

/** The app that created a connection, and the app on whose behalf. */
private fun Store.users(c: Connection) = setOfNotNull(user(c.uid), c.forUid?.let(::user))

private fun users(ui: Ui): List<User> = ui.store.connections.orEmpty()
	.flatMap { c -> ui.store.users(c).map { it to c } }.groupBy({ it.first }, { it.second })
	.map { (uid, all) -> User(uid, ui.store.app(uid), all) }

private fun connections(ui: Ui, uid: Int) = ui.store.connections.orEmpty().filter { uid in ui.store.users(it) }

private fun source(ui: Ui, uid: Int, c: Connection): Source {
	val by = ui.store.user(c.uid)
	val whose = c.forUid?.let(ui.store::user)
	return when {
		by != uid -> Source(by = by)
		whose != null && whose != uid -> Source(whose = whose)
		ui.store.app(uid)?.shared != false -> Source(process = c.process)
		else -> Source()
	}
}

@Composable
private fun name(ui: Ui, uid: Int) = ui.store.app(uid)?.label ?: when {
	uid == SYSTEM -> stringResource(R.string.rule_system)
	uid == NOBODY -> stringResource(R.string.uid_none)
	// Only the module has the complete list of apps and can detect that one was uninstalled.
	ui.store.missing(uid) -> stringResource(if (ui.store.mode == Mode.BPF) R.string.uid_removed else R.string.uid_unseen, uid)
	else -> stringResource(R.string.uid_unknown, uid)
}

/** Null for connections of the app itself. */
@Composable
private fun name(ui: Ui, uid: Int, source: Source) = when {
	source.by != null -> stringResource(R.string.by_app, name(ui, source.by))
	source.whose != null -> stringResource(R.string.for_app, name(ui, source.whose))
	source.process != null -> ui.store.app(uid)?.member(source.process)?.label ?: source.process
	else -> null
}

private fun Why.text(guard: Guard?) = when (this) {
	Why.LINK -> R.string.why_link
	Why.LAN -> if (guard == Guard.BLOCKING) R.string.why_lan_blocked else R.string.why_lan
	Why.PROTOCOL -> R.string.why_protocol
	Why.FULL -> R.string.why_full
}

private val Route?.way get() = this?.label ?: R.string.conn_rejected

@Composable
fun ActivityPage(ui: Ui) {
	val users = users(ui)
	val kinds = listOf(Route.PROXY.label, Route.DIRECT.label, R.string.conn_rejected).filter { kind -> users.any { user -> user.connections.any { it.outcome.way == kind } } }
	var chosen by rememberSaveable { mutableStateOf<Int?>(null) }
	val filter = chosen.takeIf { it in kinds && kinds.size > 1 }
	val shown = if (filter == null) users else users.mapNotNull { user ->
		user.copy(connections = user.connections.filter { it.outcome.way == filter }).takeIf { it.connections.isNotEmpty() }
	}
	val now = now()
	ListPage(
		stringResource(R.string.activity_title), ui::back,
		action = {
			if (users.isNotEmpty()) TopAction(stringResource(R.string.clear)) {
				ui.scope.launch { ui.store.clearConnections()?.let(ui::refuse) ?: ui.confirm() }
			}
		},
	) {
		if (kinds.size > 1) item(key = "filter") {
			Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(bottom = 14.dp), Arrangement.spacedBy(8.dp)) {
				for (kind in listOf(null) + kinds) ToggleButton(
					filter == kind,
					{
						chosen = kind
						ui.tick()
					},
					Modifier.semantics { role = Role.RadioButton },
					colors = ToggleButtonDefaults.colors(containerColor = MaterialTheme.colorScheme.surfaceContainerHighest),
				) { Text(stringResource(kind ?: R.string.filter_all)) }
			}
		}
		itemsIndexed(shown, { _, user -> user.uid }) { i, user ->
			SegmentedListItem(
				{ ui.open(Page.AppActivity(user.uid)) }, ListItemDefaults.segmentedShapes(i, shown.size), Modifier.animateItem(), colors = rowColors(),
				leadingContent = user.app?.let { { AppIcon(it) } },
				supportingContent = {
					val all = remember(user, ui.store.apps) { user.connections.groupBy { source(ui, user.uid, it).by } }
					val by = when {
						null in all -> null
						all.size == 1 -> stringResource(R.string.by_app, name(ui, all.keys.first()!!))
						else -> stringResource(R.string.by_others)
					}
					val ways = (all[null] ?: user.connections).map { it.outcome.way }.distinct().map { stringResource(it) }.joinToString(stringResource(R.string.list_sep))
					Text(joined(ways, by, ago(user.connections.first().last, now)))
				},
			) { Text(name(ui, user.uid)) }
		}
		if (shown.isEmpty() && ui.store.connections != null) nothing()
		if (ui.store.hidesDirect) item(key = "direct") {
			Text(
				stringResource(R.string.activity_direct_hidden), Modifier.fillMaxWidth().padding(16.dp, 14.dp, 16.dp, 0.dp),
				MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium,
			)
		}
	}
}

private fun LazyListScope.nothing() = item(key = "none") { Nothing(R.drawable.history, Shapes.cookie6, stringResource(R.string.activity_none)) }

@Composable
fun AppActivityPage(ui: Ui, uid: Int) {
	val app = ui.store.app(uid)
	val parts = connections(ui, uid).groupBy { source(ui, uid, it) }
		.map { (source, all) -> Triple(source, name(ui, uid, source), all.hosts()) }
		.sortedWith(compareBy({ it.first.by != null }, { it.first.whose != null }, { it.second == null && app?.shared == true }, { it.second }))
	val processes = parts.any { it.first.process != null }
	val now = now()
	ListPage(null, ui::back) {
		item(key = "app") {
			Column(Modifier.fillMaxWidth().padding(8.dp, 8.dp, 8.dp, 18.dp), Arrangement.spacedBy(14.dp), Alignment.CenterHorizontally) {
				if (app != null) AppIcon(app, size = 72.dp)
				Centered(name(ui, uid), MaterialTheme.typography.headlineMediumEmphasized, MaterialTheme.colorScheme.onSurface, Modifier.semantics { heading() })
				if (uid == NOBODY) Centered(stringResource(R.string.uid_none_why), MaterialTheme.typography.bodyLarge)
			}
		}
		ui.store.troubles[uid]?.let { item(key = "trouble") { TroubleCard(it) } }
		if (app != null) item(key = "route") {
			val routes = ui.store.routes
			val route = stringResource(routes.effective(app).label)
			SegmentedListItem(
				{ ui.overlay = Overlay.RouteOf(setOf(app.uid)) }, ListItemDefaults.segmentedShapes(0, 1), colors = rowColors(),
				supportingContent = { Text(if (routes.own(app) != null) route else stringResource(R.string.route_default_is, route)) },
			) { Text(stringResource(R.string.route)) }
		}
		for ((source, name, hosts) in parts) {
			item(key = "$source") {
				GroupLabel(name ?: stringResource(if (processes) R.string.process_unknown else R.string.activity_recent), Modifier.animateItem())
			}
			itemsIndexed(hosts, { _, host -> "$source ${host.outcome} ${host.name}" }) { i, host ->
				SegmentedListItem(
					{ ui.open(Page.HostActivity(uid, host.name, host.outcome, source)) }, ListItemDefaults.segmentedShapes(i, hosts.size), Modifier.animateItem(), colors = rowColors(),
					supportingContent = { Text(joined(stringResource(host.outcome.way).takeIf { host.outcome != null }, DNS.takeIf { host.dns }, count(host.connections), ago(host.last, now))) },
				) { Text(host.name) }
			}
		}
		if (parts.isEmpty() && ui.store.connections != null) nothing()
	}
}

@Composable
fun HostActivityPage(ui: Ui, uid: Int, host: String, outcome: Route?, source: Source) {
	val clipboard = LocalClipboard.current
	val all = connections(ui, uid).filter { it.host == host && it.outcome == outcome && source(ui, uid, it) == source }
	val last = all.firstOrNull()
	LaunchedEffect(last?.gen) { if (last?.gen != null && last.gen != ui.store.rules?.gen) ui.store.loadRules() }
	ListPage(
		host, ui::back, titleStyle = MaterialTheme.typography.headlineMediumEmphasized,
		action = {
			TopAction(stringResource(android.R.string.copy)) { ui.scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText(null, host))) } }
		},
	) {
		if (last != null) {
			item(key = "route") {
				val route = stringResource(outcome.way)
				val why = last.why?.let { stringResource(it.text(ui.store.status?.guard)) } ?: if (uid == NOBODY) stringResource(R.string.uid_none_why) else null
				val rule = last.rule?.takeIf { last.gen == ui.store.rules?.gen }
				if (rule == null) SegmentedListItem(
					ListItemDefaults.segmentedShapes(0, 1), colors = rowColors(),
					supportingContent = why?.let { { Text(it) } },
				) { Text(route) }
				else SegmentedListItem(
					{ ui.open(Page.CurrentRules(rule)) }, ListItemDefaults.segmentedShapes(0, 1), colors = rowColors(),
					supportingContent = {
						// If a connection was rejected for another reason, its rule still contains the route, such as
						// proxy.
						val by = joined(last.route.takeIf { it != outcome }?.let { stringResource(it.label) }, stringResource(R.string.rule_n, rule))
						Text(listOfNotNull(why, by).joinToString("\n"))
					},
				) { Text(route) }
			}
			item(key = "count") {
				GroupLabel(joined(name(ui, uid, source), count(all)))
			}
		}
		itemsIndexed(all, { _, c -> c.id }) { i, c ->
			SegmentedListItem(
				ListItemDefaults.segmentedShapes(i, all.size), Modifier.animateItem(), colors = rowColors(),
				supportingContent = {
					val time = if (c.last == c.time) clock(c.time) else stringResource(R.string.time_range, clock(c.time), clock(c.last))
					val state = if (c.refused > 0) refused(c.refused) else stringResource(if (c.open) R.string.conn_open else R.string.conn_closed)
					Text(joined(if (c.dns) DNS else c.protocol, time, state))
				},
			) { Text(c.endpoint) }
		}
		if (all.isEmpty() && ui.store.connections != null) nothing()
	}
}

@Composable
private fun joined(vararg parts: String?) = parts.filterNotNull().reduce { a, b -> stringResource(R.string.joined, a, b) }

@Composable
private fun refused(count: Int) = pluralStringResource(R.plurals.conn_refused, count, count)

/** Number of connections, or of rejections of a single one. */
@Composable
private fun count(all: List<Connection>): String {
	val made = all.count { it.refused == 0 }
	val refused = all.sumOf { it.refused }
	return joined(
		if (made > 0) pluralStringResource(R.plurals.conn_count, made, made) else null,
		if (refused > 0) refused(refused) else null,
	)
}

/** Unix time in seconds, updated every 20 seconds. */
@Composable
private fun now(): Long {
	val now by produceState(Instant.now().epochSecond) {
		while (true) {
			delay(20_000)
			value = Instant.now().epochSecond
		}
	}
	return now
}

@Composable
private fun ago(time: Long, now: Long): String {
	val minutes = ((now - time) / 60).toInt()
	return when {
		minutes < 1 -> stringResource(R.string.just_now)
		minutes < 60 -> stringResource(R.string.minutes_ago, minutes)
		else -> stringResource(R.string.hours_ago, minutes / 60)
	}
}

@Composable
private fun clock(time: Long): String {
	val locale = LocalLocale.current.platformLocale
	val context = LocalContext.current
	val format = remember(locale) {
		DateTimeFormatter.ofPattern(DateFormat.getBestDateTimePattern(locale, if (DateFormat.is24HourFormat(context)) "Hms" else "hms"), locale)
	}
	return format.format(Instant.ofEpochSecond(time).atZone(ZoneId.systemDefault()))
}
