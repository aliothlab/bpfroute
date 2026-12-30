// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.content.ClipData
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.core.Line
import kotlinx.coroutines.launch

/** The current rules, read-only. The rule [Page.CurrentRules.hit] is highlighted. */
@Composable
fun RulesPage(ui: Ui, hit: Int?) {
	val rules = ui.store.rules
	val list = rememberLazyListState()
	val clipboard = LocalClipboard.current
	LaunchedEffect(ui.store.routes) {
		ui.store.loadRules()?.let(ui::refuse)
		val at = ui.store.rules?.lines?.indexOfFirst { it.n == hit } ?: -1
		if (at > 0) list.scrollToItem(at + HEADERS, -list.layoutInfo.viewportSize.height / 3)
	}
	ListPage(
		stringResource(R.string.rules_title), ui::back, list,
		action = {
			if (!rules?.lines.isNullOrEmpty()) TopAction(stringResource(android.R.string.copy)) {
				val text = rules.lines.joinToString("\n", transform = Line::text)
				ui.scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText(null, text))) }
			}
		},
	) {
		item(key = "note") {
			Text(
				stringResource(R.string.rules_note), Modifier.fillMaxWidth().padding(start = 8.dp, end = 8.dp, bottom = 18.dp),
				MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium,
			)
		}
		val lines = rules?.lines.orEmpty()
		items(lines, Line::n) { line ->
			val shapes = ListItemDefaults.segmentedShapes(lines.indexOf(line), lines.size)
			val about = about(ui, line)
			val marked = line.n == hit
			val colors = if (!marked) rowColors() else ListItemDefaults.segmentedColors(
				containerColor = MaterialTheme.colorScheme.secondaryContainer, contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
				supportingContentColor = MaterialTheme.colorScheme.onSecondaryContainer, leadingContentColor = MaterialTheme.colorScheme.onSecondaryContainer,
			)
			SegmentedListItem(
				shapes, colors = colors,
				leadingContent = { Text("${line.n}", style = MaterialTheme.typography.bodySmall) },
				supportingContent = about?.let { { Text(it) } },
			) { Text(line.text.replace(" -> ", " ->\u00A0"), style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace)) }
		}
	}
}

/** Number of list items before the first rule. */
private const val HEADERS = 2
private val PACKAGE = Regex("""app\(([^@,)]+)(?:@(\d+))?""")

@Composable
private fun about(ui: Ui, line: Line): String? = when (line.kind) {
	"app" -> remember(line, ui.store.apps) {
		PACKAGE.find(line.text)?.destructured?.let { (name, user) ->
			val key = "$name@${user.ifEmpty { "0" }}"
			ui.store.apps?.find { key in it.keys }?.label
		}
	}
	"dns" -> stringResource(R.string.rule_dns)
	"lan" -> stringResource(R.string.rule_lan)
	"exempt" -> stringResource(R.string.rule_exempt)
	"final" -> stringResource(R.string.rule_final)
	else -> null
}
