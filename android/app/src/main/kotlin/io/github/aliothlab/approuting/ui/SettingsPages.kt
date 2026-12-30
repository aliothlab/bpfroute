// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.app.LocaleManager
import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Intent
import android.graphics.drawable.Icon
import android.provider.Settings
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.Tile
import io.github.aliothlab.approuting.core.Guard
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.Setting
import io.github.aliothlab.approuting.core.text
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray

@Composable
fun SettingsPage(ui: Ui) {
	val context = LocalContext.current
	// The language can also be changed in the system settings. If the system language is selected, no other event
	// follows.
	val locales = remember(ui.overlay, LocalConfiguration.current) { context.getSystemService(LocaleManager::class.java).applicationLocales }
	val language = LANGUAGES.find { !locales.isEmpty && it.first.startsWith(locales.get(0).language) }?.second ?: stringResource(R.string.system_default)
	val name = stringResource(R.string.app_name)
	fun addTile() = context.getSystemService(StatusBarManager::class.java).requestAddTileService(
		ComponentName(context, Tile::class.java), name, Icon.createWithResource(context, R.drawable.alt_route), context.mainExecutor,
	) { if (it == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED) ui.store.tileAdded(true) }

	ListPage(stringResource(R.string.settings_title), ui::back) {
		val mode = ui.store.mode
		if (mode != null) {
			val vpn = mode == Mode.VPN
			item(key = "mode") {
				SegmentedListItem(
					{ ui.overlay = Overlay.Modes }, ListItemDefaults.segmentedShapes(0, if (vpn) 2 else 1), colors = rowColors(),
					supportingContent = { Text(stringResource(mode.label)) },
				) { Text(stringResource(R.string.mode_title)) }
			}
			if (vpn) item(key = "always on") {
				SegmentedListItem(
					{ context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }, ListItemDefaults.segmentedShapes(1, 2), colors = rowColors(),
					supportingContent = {
						Text(
							stringResource(
								when (ui.store.status?.guard) {
									Guard.BLOCKING -> R.string.always_on_blocking
									Guard.ALWAYS_ON -> R.string.always_on_open
									else -> R.string.always_on_off
								},
							),
						)
					},
				) { Text(stringResource(R.string.always_on_vpn)) }
			}
			val (switches, dns) = ui.store.options.let { it.switches.toList() to it.remoteDns }
			val first = if (dns == null) 0 else 1
			val count = first + switches.size
			if (count > 0) item(key = "options gap") { Spacer(Modifier.height(12.dp)) }
			if (dns != null) item(key = "remote dns") {
				SegmentedListItem(
					{ ui.overlay = Overlay.RemoteDns }, ListItemDefaults.segmentedShapes(0, count), colors = rowColors(), supportingContent = { Text(dns) },
				) { Text(stringResource(R.string.remote_dns)) }
			}
			itemsIndexed(switches, { _, (setting) -> setting }) { i, (setting, on) ->
				SegmentedListItem(
					checked = on, onCheckedChange = { ui.set(setting, it) }, shapes = ListItemDefaults.segmentedShapes(first + i, count).let { it.copy(selectedShape = it.shape) }, colors = switchColors(),
					trailingContent = { Switch(on, null) }, supportingContent = { Text(stringResource(setting.summary(on, ui.store.status?.guard))) },
				) { Text(stringResource(setting.title)) }
			}
			item(key = "mode gap") { Spacer(Modifier.height(12.dp)) }
		}
		val count = if (ui.store.tile) 1 else 2
		item(key = "language") {
			SegmentedListItem(
				{ ui.overlay = Overlay.Language }, ListItemDefaults.segmentedShapes(0, count), colors = rowColors(), supportingContent = { Text(language) },
			) { Text(stringResource(R.string.language)) }
		}
		if (count == 2) item(key = "tile") {
			SegmentedListItem({ addTile() }, ListItemDefaults.segmentedShapes(1, 2), colors = rowColors()) { Text(stringResource(R.string.add_tile)) }
		}
		item(key = "gap") { Spacer(Modifier.height(12.dp)) }
		item(key = "licenses") {
			SegmentedListItem({ ui.open(Page.Licenses) }, ListItemDefaults.segmentedShapes(0, 2), colors = rowColors()) { Text(stringResource(R.string.licenses)) }
		}
		item(key = "version") {
			val app = remember { context.packageManager.getPackageInfo(context.packageName, 0).versionName }
			// Only displayed if the version of the module differs because its update has failed.
			val module = ui.store.status?.takeIf { it.stale }?.version
			SegmentedListItem(
				ListItemDefaults.segmentedShapes(1, 2), colors = rowColors(),
				supportingContent = { Text(if (module == null) "$app" else "$app (bpfroute $module)") },
			) { Text(stringResource(R.string.version)) }
		}
	}
}

/** The state is already indicated by the switch. */
@Composable
private fun switchColors() = rowColors().let {
	it.copy(selectedContainerColor = it.containerColor, selectedContentColor = it.contentColor, selectedSupportingContentColor = it.supportingContentColor)
}

private val Setting.title
	get() = when (this) {
		Setting.LAN -> R.string.bypass_lan
		Setting.NETWORK_CHECK -> R.string.network_check
	}

/** Describes the current state, not the effect of the switch. */
private fun Setting.summary(on: Boolean, guard: Guard?) = when (this) {
	Setting.LAN -> if (guard == Guard.BLOCKING) R.string.bypass_lan_blocked else if (on) R.string.bypass_lan_on else R.string.bypass_lan_off
	Setting.NETWORK_CHECK -> if (on) R.string.network_check_on else R.string.network_check_off
}

/** A library included in the app. [text] is null for the Apache license. */
private class Library(val name: String, val license: String, val text: String?)

@Composable
private fun libraries(): List<Library> {
	val resources = LocalResources.current
	val all by produceState(emptyList()) {
		value = withContext(Dispatchers.IO) {
			val engine = JSONArray(resources.openRawResource(R.raw.engine_licenses).bufferedReader().readText())
			val others = listOf("Jetpack Compose", "Kotlin", "kotlinx.coroutines", "Material Symbols").map { Library(it, "Apache-2.0", null) }
			(others + (0..<engine.length()).map(engine::getJSONObject).map { Library(it.getString("name"), it.getString("license"), it.text("text")) })
				.sortedBy { it.name.lowercase() }
		}
	}
	return all
}

@Composable
fun LicensesPage(ui: Ui) {
	val libraries = libraries()
	ListPage(stringResource(R.string.licenses), ui::back) {
		itemsIndexed(libraries, { _, it -> it.name }) { i, it ->
			SegmentedListItem(
				{ ui.open(Page.License(it.name)) }, ListItemDefaults.segmentedShapes(i, libraries.size), colors = rowColors(),
				supportingContent = { Text(it.license) },
			) { Text(it.name) }
		}
	}
}

@Composable
fun LicensePage(ui: Ui, name: String) {
	val resources = LocalResources.current
	val library = libraries().find { it.name == name }
	val text by produceState(emptyList(), library) {
		if (library == null) return@produceState
		value = withContext(Dispatchers.IO) {
			(library.text ?: resources.openRawResource(R.raw.apache_2_0).bufferedReader().readText()).trim('\n').split(BLANK)
		}
	}
	ListPage(name, ui::back) {
		itemsIndexed(text) { _, paragraph ->
			Text(
				paragraph.trimIndent().lineSequence().joinToString(" ") { it.trim() }, Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp),
				MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall,
			)
		}
	}
}

private val BLANK = Regex("\\n\\s*\\n")
