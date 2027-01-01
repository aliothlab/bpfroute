// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.app.LocaleManager
import android.os.LocaleList
import android.text.format.DateUtils
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.core.App
import io.github.aliothlab.approuting.core.Denial
import io.github.aliothlab.approuting.core.Guard
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.REMOTE_DNS
import io.github.aliothlab.approuting.core.Role
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Trouble
import io.github.aliothlab.approuting.core.text
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch

@Composable
fun Overlays(ui: Ui) {
	when (val overlay = ui.overlay) {
		null -> {}
		Overlay.Language -> LanguageSheet(ui)
		Overlay.Modes -> ModeSheet(ui)
		Overlay.RemoteDns -> RemoteDnsSheet(ui)
		Overlay.DefaultRoute -> DefaultRouteSheet(ui)
		is Overlay.RouteOf -> RouteSheet(ui, overlay.uids)
		is Overlay.Confirm -> Confirm(ui, overlay)
	}
	ui.leaving?.let { LeaveVpn(it) }
}

@Composable
private fun SheetTitle(text: String) =
	Text(text, Modifier.padding(start = 8.dp, end = 8.dp, bottom = 18.dp).semantics { heading() }, style = MaterialTheme.typography.headlineSmallEmphasized)

private data class Option(val title: String, val summary: String? = null)

@Composable
private fun OptionRow(option: Option, selected: Boolean, index: Int, count: Int, onClick: () -> Unit) = SegmentedListItem(
	selected, onClick, ListItemDefaults.segmentedShapes(index, count),
	colors = rowColors(),
	supportingContent = option.summary?.let { { Text(it) } },
	trailingContent = if (selected) ({ Check() }) else null,
) { Text(option.title) }

/** The effect of a route in the current mode on [uids], or on the default. [proxy] describes [Route.PROXY]. */
@Composable
private fun option(ui: Ui, route: Route, @StringRes proxy: Int?, uids: Set<Int> = emptySet()) = Option(
	stringResource(route.label),
	when (route) {
		Route.PROXY -> proxy
		// The engine only forwards connections to the internet.
		Route.DIRECT -> if (ui.store.status?.guard == Guard.BLOCKING) R.string.route_direct_forwarded else R.string.route_direct_summary
		Route.LAN -> R.string.route_lan_summary
		Route.BLOCK -> when (ui.store.status?.denial(uids)) {
			Denial.OFFLINE, null -> R.string.route_block_offline
			Denial.BLOCKED -> R.string.route_block_system
			Denial.REJECTED -> R.string.route_block_rejected
		}
	}?.let { stringResource(it) },
)

private val Ui.routes get() = Route.entries.filter { it != Route.LAN || store.opensLan }

/** Selects the route of everything without a route of its own. */
@Composable
private fun DefaultRouteSheet(ui: Ui) = Sheet({ ui.overlay = null }) { close ->
	SheetTitle(stringResource(R.string.default_route))
	val now = ui.store.active.default
	ui.routes.forEachIndexed { i, route ->
		val option = option(ui, route, if (ui.store.opensLan) R.string.route_proxy_default else R.string.route_proxy_no_lan)
		OptionRow(option, route == now, i, ui.routes.size) { close { if (route != now) ui.change(emptySet(), route) } }
	}
}

/** Selects the route of an app, of components that share a UID, or of several apps. */
@Composable
private fun RouteSheet(ui: Ui, uids: Set<Int>) = Sheet({ ui.overlay = null }) { close ->
	val apps = ui.apps(uids)
	val routes = ui.store.active
	val one = apps.singleOrNull()
	Row(Modifier.padding(start = 8.dp, end = 8.dp, bottom = 18.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
		if (one != null) AppIcon(one)
		Column {
			Text(
				one?.label ?: pluralStringResource(R.plurals.app_count, apps.size, apps.size),
				Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLargeEmphasized,
			)
			one?.about?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium) }
		}
	}
	if (one?.shared == true) Members(one)
	one?.let { ui.store.troubles[it.uid] }?.let { TroubleCard(it) }
	val own = apps.map(routes::own).distinct()
	// With a VPN, the routing of these calls is not determined by this app.
	if (ui.store.mode != Mode.VPN && one?.role == Role.NETWORK && routes.effective(one).let { it == Route.PROXY || it == Route.DIRECT }) Text(
		stringResource(R.string.wifi_calling_note), Modifier.padding(start = 8.dp, end = 8.dp, bottom = 14.dp),
		MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium,
	)
	val lan = apps.map(routes::opensLan).distinct().singleOrNull()
	val options = listOf(null) + ui.routes
	options.forEachIndexed { i, route ->
		val option = if (route != null) option(ui, route, lan?.let { if (it) R.string.route_proxy_lan else R.string.route_proxy_no_lan }, uids)
		else Option(stringResource(R.string.route_default), stringResource(R.string.route_default_now, stringResource(routes.default.label)))
		OptionRow(option, own == listOf(route), i, options.size) { close { if (own != listOf(route)) ui.change(uids, route) } }
	}
	if (ui.store.opensLan && apps.isNotEmpty() && apps.all { routes.effective(it) == Route.PROXY }) {
		Spacer(Modifier.height(12.dp))
		SwitchRow(stringResource(R.string.allow_lan), lan == true, 0, 1) { ui.allowLan(uids, it) }
	}
}

private val App.about
	@StringRes get() = if (disabled) R.string.app_disabled else when (role) {
		Role.PHONE -> R.string.role_phone
		Role.NETWORK -> R.string.role_network
		Role.PORTAL -> R.string.role_portal
		null -> if (clone) R.string.app_cloned else null
	}

/** Describes a problem, above the options that may solve it. */
@Composable
fun TroubleCard(trouble: Trouble, modifier: Modifier = Modifier) = Row(
	modifier.fillMaxWidth().padding(bottom = 14.dp).background(MaterialTheme.colorScheme.errorContainer, MaterialTheme.shapes.large).padding(16.dp),
	Arrangement.spacedBy(16.dp),
) {
	val color = MaterialTheme.colorScheme.onErrorContainer
	Icon(painterResource(R.drawable.warning_f), null, tint = color)
	Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
		Text(stringResource(R.string.trouble_title), color = color, style = MaterialTheme.typography.titleMediumEmphasized)
		val time = trouble.since * 1000
		val since = DateUtils.formatDateTime(
			LocalContext.current, time, DateUtils.FORMAT_SHOW_TIME or if (DateUtils.isToday(time)) 0 else DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_ABBREV_MONTH or DateUtils.FORMAT_NO_YEAR,
		)
		Text(
			if (trouble.name == null) pluralStringResource(R.plurals.trouble_body, trouble.count, trouble.count, since)
			else pluralStringResource(R.plurals.trouble_body_name, trouble.count, trouble.count, since, trouble.name),
			color = color, style = MaterialTheme.typography.bodyMedium,
		)
	}
}

@Composable
private fun Members(app: App) = Column(Modifier.padding(start = 8.dp, end = 8.dp, bottom = 18.dp)) {
	val names = app.members.map { it.label }.distinct()
	var all by remember { mutableStateOf(names.size <= MEMBERS) }
	Text(
		pluralStringResource(R.plurals.shared_uid_note, app.members.size, app.members.size), Modifier.padding(bottom = 8.dp),
		MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium,
	)
	FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp), itemVerticalAlignment = Alignment.CenterVertically) {
		for (name in if (all) names else names.take(MEMBERS)) Text(
			name, Modifier.background(MaterialTheme.colorScheme.surfaceContainerHighest, RoundedCornerShape(8.dp)).padding(12.dp, 6.dp),
			style = MaterialTheme.typography.bodyMediumEmphasized,
		)
		if (!all) TextButton({ all = true }, ButtonDefaults.shapes()) {
			Text(stringResource(R.string.show_all))
		}
	}
}

private const val MEMBERS = 8

@Composable
private fun Confirm(ui: Ui, overlay: Overlay.Confirm) {
	val critical = ui.apps(overlay.critical)
	val default = overlay.route?.takeIf { overlay.uids.isEmpty() }
	val text = listOfNotNull(
		R.string.default_scope.takeIf { default != null },
		R.string.default_denies.takeIf { default?.denies == true },
		R.string.critical_core.takeIf { critical.any(App::core) },
		R.string.critical_call.takeIf { critical.any { it.role == Role.PHONE || it.role == Role.NETWORK } },
		R.string.critical_portal.takeIf { critical.any { it.role == Role.PORTAL } },
	).map { stringResource(it) }
	val title = when {
		default != null -> stringResource(R.string.default_change, stringResource(default.label))
		critical.size == 1 -> stringResource(R.string.critical_title, critical.single().label)
		else -> stringResource(R.string.critical_title_many)
	}
	AlertDialog(
		{ ui.overlay = null },
		confirmButton = { TextButton({ ui.change(overlay.uids, overlay.route, sure = true) }, ButtonDefaults.shapes()) { Text(stringResource(R.string.go_on)) } },
		dismissButton = { TextButton({ ui.overlay = null }, ButtonDefaults.shapes()) { Text(stringResource(R.string.cancel)) } },
		title = { Text(title) },
		text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(16.dp)) { text.forEach { Text(it) } } },
	)
}

/** Everything else is ready at this point, so the system settings open immediately. */
@Composable
private fun LeaveVpn(answer: CompletableDeferred<Boolean>) = AlertDialog(
	{ answer.complete(false) },
	confirmButton = {
		val window = dialogWindow()
		fun open() {
			// The dialog is closed when the user returns, without an animation of its own.
			window?.setWindowAnimations(0)
			answer.complete(true)
		}
		TextButton(::open, ButtonDefaults.shapes()) { Text(stringResource(R.string.open_settings)) }
	},
	dismissButton = { TextButton({ answer.complete(false) }, ButtonDefaults.shapes()) { Text(stringResource(R.string.cancel)) } },
	title = { Text(stringResource(R.string.leave_vpn_title)) },
	text = { Text(stringResource(R.string.leave_vpn_body)) },
)

/** Root access, or stopping the VPN of another app, is only requested after a mode that requires it was selected. */
@Composable
fun ModeRows(ui: Ui, onDone: () -> Unit) {
	var checking by remember { mutableStateOf<Mode?>(null) }
	var failed by remember { mutableStateOf<Pair<Mode, Problem>?>(null) }
	fun choose(mode: Mode) {
		if (checking != null) return
		if (mode == ui.store.mode) return onDone()
		ui.scope.launch {
			checking = mode
			failed = null
			var declined = false
			// If routing is not active, the VPN permission is not required yet.
			val problem = if (!ui.store.running || ui.allowed(mode)) ui.store.choose(mode) { declined = !ui.leaveVpn() } else Problem.CONSENT
			checking = null
			if (problem == null) {
				ui.confirm()
				onDone()
				return@launch
			}
			if (declined) return@launch
			ui.reject()
			if (problem != Problem.CONSENT) failed = mode to problem
		}
	}
	Mode.entries.forEachIndexed { i, mode ->
		val selected = mode == ui.store.mode
		SegmentedListItem(
			selected, onClick = { choose(mode) }, shapes = ListItemDefaults.segmentedShapes(i, Mode.entries.size),
			colors = rowColors(),
			supportingContent = {
				val problem = failed?.takeIf { it.first == mode }?.second
				when {
					checking == mode -> Text(stringResource(if (ui.store.installing) R.string.status_installing else if (ui.store.mode == null) R.string.mode_checking else R.string.status_switching))
					problem != null -> Text(stringResource(problem.text ?: R.string.err_start_title), color = MaterialTheme.colorScheme.error)
					else -> Text(stringResource(if (mode == Mode.VPN) R.string.mode_vpn_summary else R.string.mode_bpf_summary))
				}
			},
			trailingContent = if (selected) ({ Check() }) else null,
		) { Text(stringResource(mode.label)) }
	}
}

@Composable
private fun ModeSheet(ui: Ui) = Sheet({ ui.overlay = null }) { close ->
	SheetTitle(stringResource(R.string.mode_title))
	ModeRows(ui) { close {} }
}

/** Selects the resolver used through the proxy. */
@Composable
private fun RemoteDnsSheet(ui: Ui) = Sheet({ ui.overlay = null }) { close ->
	val store = ui.store
	val now = store.options.remoteDns
	var custom by rememberSaveable { mutableStateOf(now != REMOTE_DNS) }
	val address = rememberTextFieldState(now.takeIf { custom }.orEmpty())
	var wrong by remember { mutableStateOf(false) }
	val typed = "${address.text}".trim()
	fun save(address: String) = close {
		if (address != store.options.remoteDns) ui.attempt { store.setRemoteDns(address) }
	}
	LaunchedEffect(typed) { wrong = false }
	SheetTitle(stringResource(R.string.remote_dns))
	OptionRow(Option(stringResource(R.string.remote_dns_default), REMOTE_DNS), !custom, 0, if (custom) 3 else 2) { save(REMOTE_DNS) }
	OptionRow(Option(stringResource(R.string.dns_custom)), custom, 1, if (custom) 3 else 2) { custom = true }
	if (custom) Field(address, R.string.dns_server, 2, 3, KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done))
	Note(stringResource(R.string.remote_dns_note), MaterialTheme.colorScheme.onSurfaceVariant)
	if (wrong) Note(stringResource(R.string.dns_err_address), MaterialTheme.colorScheme.error, Modifier.semantics { liveRegion = LiveRegionMode.Assertive })
	if (custom && typed != now) Save(typed.isNotEmpty()) {
		if (store.plain(typed)) return@Save save(typed)
		wrong = true
		ui.reject()
	}
}

/** Names of languages are not translated. */
val LANGUAGES = listOf("zh-CN" to "简体中文", "en" to "English")

@Composable
private fun LanguageSheet(ui: Ui) = Sheet({ ui.overlay = null }) { close ->
	val manager = LocalContext.current.getSystemService(LocaleManager::class.java)
	val chosen = manager.applicationLocales.takeIf { !it.isEmpty }?.get(0)?.language
	val system = if (manager.systemLocales.get(0).language == "zh") LANGUAGES[0].second else LANGUAGES[1].second
	SheetTitle(stringResource(R.string.language))
	OptionRow(Option(stringResource(R.string.system_default), system), chosen == null, 0, 3) { close { manager.applicationLocales = LocaleList.getEmptyLocaleList() } }
	LANGUAGES.forEachIndexed { i, (tag, name) ->
		OptionRow(Option(name), chosen == tag.substringBefore('-'), i + 1, 3) { close { manager.applicationLocales = LocaleList.forLanguageTags(tag) } }
	}
}
