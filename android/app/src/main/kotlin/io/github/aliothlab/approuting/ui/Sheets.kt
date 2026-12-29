// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.app.LocaleManager
import android.os.LocaleList
import android.text.format.DateUtils
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.SheetState
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.core.App
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Role
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Trouble
import io.github.aliothlab.approuting.core.text
import kotlinx.coroutines.launch

@Composable
fun Overlays(ui: Ui) {
	when (val overlay = ui.overlay) {
		null -> {}
		Overlay.Language -> LanguageSheet(ui)
		is Overlay.RouteOf -> RouteSheet(ui, overlay.uids)
		is Overlay.Confirm -> Confirm(ui, overlay)
	}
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

/** Where the traffic of one app, of components that share a uid, or of several apps goes. */
@Composable
private fun RouteSheet(ui: Ui, uids: Set<Int>) = Sheet({ ui.overlay = null }) { close ->
	val apps = ui.apps(uids)
	val routes = ui.store.routes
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
	val options = listOf(null) + Route.entries
	options.forEachIndexed { i, route ->
		val option = when (route) {
			null -> Option(stringResource(R.string.route_default), stringResource(R.string.route_default_now, stringResource(routes.default.label)))
			Route.LAN -> Option(stringResource(route.label), stringResource(R.string.route_lan_summary))
			Route.BLOCK -> Option(stringResource(route.label), stringResource(R.string.route_reject_summary))
			else -> Option(stringResource(route.label))
		}
		OptionRow(option, own == listOf(route), i, options.size) { close { ui.change(uids, route) } }
	}
}

private val App.about
	@StringRes get() = when (role) {
		Role.PHONE -> R.string.role_phone
		Role.NETWORK -> R.string.role_network
		Role.PORTAL -> R.string.role_portal
		null -> if (clone) R.string.app_cloned else null
	}

/** What went wrong, above the choices that may help. */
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
			Text(pluralStringResource(R.plurals.a11y_more_apps, names.size - MEMBERS, names.size - MEMBERS))
		}
	}
}

private const val MEMBERS = 8

@Composable
private fun Confirm(ui: Ui, overlay: Overlay.Confirm) {
	val critical = ui.apps(overlay.critical)
	val text = listOfNotNull(
		R.string.critical_core.takeIf { critical.any(App::core) },
		R.string.critical_call.takeIf { critical.any { it.role == Role.PHONE || it.role == Role.NETWORK } },
		R.string.critical_portal.takeIf { critical.any { it.role == Role.PORTAL } },
	).map { stringResource(it) }
	val title = critical.singleOrNull()?.let { stringResource(R.string.critical_title, it.label) } ?: stringResource(R.string.critical_title_many)
	AlertDialog(
		{ ui.overlay = null },
		confirmButton = { TextButton({ ui.change(overlay.uids, overlay.route, sure = true) }, ButtonDefaults.shapes()) { Text(stringResource(R.string.go_on)) } },
		dismissButton = { TextButton({ ui.overlay = null }, ButtonDefaults.shapes()) { Text(stringResource(R.string.cancel)) } },
		title = { Text(title) },
		text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(16.dp)) { text.forEach { Text(it) } } },
	)
}

/** The first step: root access is only requested once the user has chosen a mode that needs it. */
@Composable
fun ModeRow(ui: Ui) {
	var checking by remember { mutableStateOf(false) }
	var problem by remember { mutableStateOf<Problem?>(null) }
	SegmentedListItem(
		onClick = {
			if (!checking) ui.scope.launch {
				checking = true
				problem = ui.store.choose()
				checking = false
				if (problem == null) ui.confirm() else ui.reject()
			}
		},
		shapes = ListItemDefaults.segmentedShapes(0, 1),
		colors = rowColors(),
		supportingContent = {
			val failed = problem
			when {
				checking -> Text(stringResource(R.string.mode_checking))
				failed != null -> Text(stringResource(failed.text ?: R.string.err_start_title), color = MaterialTheme.colorScheme.error)
				else -> Text(stringResource(R.string.mode_bpf_summary))
			}
		},
	) { Text(stringResource(R.string.mode_bpf)) }
}

/** Names of languages are written in the language itself. */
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
