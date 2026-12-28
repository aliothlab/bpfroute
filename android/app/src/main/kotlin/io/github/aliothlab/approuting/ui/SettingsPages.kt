// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.app.LocaleManager
import android.app.StatusBarManager
import android.content.ComponentName
import android.graphics.drawable.Icon
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.Tile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun SettingsPage(ui: Ui) {
	val context = LocalContext.current
	val locales = context.getSystemService(LocaleManager::class.java).applicationLocales
	val language = LANGUAGES.find { !locales.isEmpty && it.first.startsWith(locales.get(0).language) }?.second ?: stringResource(R.string.system_default)
	val name = stringResource(R.string.app_name)
	fun addTile() = context.getSystemService(StatusBarManager::class.java).requestAddTileService(
		ComponentName(context, Tile::class.java), name, Icon.createWithResource(context, R.drawable.alt_route), context.mainExecutor,
	) { if (it == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED) ui.store.tileAdded(true) }

	ListPage(stringResource(R.string.settings_title), ui::back) {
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
			val app = context.packageManager.getPackageInfo(context.packageName, 0).versionName
			val module = ui.store.status?.version
			SegmentedListItem(
				ListItemDefaults.segmentedShapes(1, 2), colors = rowColors(),
				supportingContent = { Text(if (module == null) "$app" else "$app (bpfroute $module)") },
			) { Text(stringResource(R.string.version)) }
		}
	}
}

/** Everything that is built into the app. All of it is under the same license. */
private val LIBRARIES = listOf("Jetpack Compose", "Kotlin", "kotlinx.coroutines", "Material Symbols")

@Composable
fun LicensesPage(ui: Ui) {
	val resources = LocalResources.current
	val text by produceState(emptyList()) {
		value = withContext(Dispatchers.IO) { resources.openRawResource(R.raw.apache_2_0).bufferedReader().readText().trim('\n').split("\n\n") }
	}
	ListPage(stringResource(R.string.licenses), ui::back) {
		itemsIndexed(LIBRARIES) { i, name ->
			SegmentedListItem(ListItemDefaults.segmentedShapes(i, LIBRARIES.size), colors = rowColors(), supportingContent = { Text("Apache License 2.0") }) { Text(name) }
		}
		item { Spacer(Modifier.height(16.dp)) }
		itemsIndexed(text) { _, paragraph ->
			Text(
				paragraph.trimIndent().lineSequence().joinToString(" ") { it.trim() }, Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp),
				MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall,
			)
		}
	}
}
