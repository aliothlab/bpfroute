// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.content.ClipboardManager
import android.net.InetAddresses
import android.view.WindowManager
import androidx.activity.compose.LocalActivity
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.InputTransformation
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.foundation.text.input.byValue
import androidx.compose.foundation.text.input.maxLengthTrim
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import androidx.compose.foundation.text.input.then
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SecureTextField
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldColors
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.isSensitiveData
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.core.BackendException
import io.github.aliothlab.approuting.core.Import
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.core.Step
import io.github.aliothlab.approuting.core.importServer
import io.github.aliothlab.approuting.core.text
import io.github.aliothlab.approuting.data.NetworkDns
import kotlinx.coroutines.launch

/** Reads the clipboard only when it is called, and only goes on to [then] with a usable server. */
@Composable
fun rememberImport(ui: Ui, then: (Server) -> Unit): () -> Unit {
	val clipboard = LocalContext.current.getSystemService(ClipboardManager::class.java)
	return {
		val text = clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString().orEmpty()
		when (val result = importServer(text)) {
			is Import.Ok -> then(result.server)
			else -> {
				ui.reject()
				ui.say(
					when (result) {
						Import.Method -> R.string.import_method
						Import.Plugin -> R.string.import_plugin
						else -> R.string.import_none
					},
				)
			}
		}
	}
}

private sealed interface Test {
	data object Idle : Test
	data object Running : Test
	data class Done(val ms: Int) : Test
	data class Failed(val text: Int) : Test
}

/** Used both to add the server and to change it. Nothing on this page can be captured. */
@Composable
fun ServerPage(ui: Ui, paste: Boolean) {
	Secure()
	val store = ui.store
	val scope = rememberCoroutineScope()
	val focus = LocalFocusManager.current
	val adding = rememberSaveable { store.step == Step.SERVER }
	val host = rememberTextFieldState()
	val port = rememberTextFieldState()
	val key = remember { TextFieldState() }
	val dns = rememberTextFieldState()
	/** Whether the user names who is asked for the server's address. */
	var custom by rememberSaveable { mutableStateOf(false) }
	val typed = Server("${host.text}", "${port.text}", "${key.text}").let { if (custom && it.domain) it.copy(dns = "${dns.text}") else it }
	var saved by remember { mutableStateOf<Server?>(null) }
	var visible by remember { mutableStateOf(false) }
	var saving by remember { mutableStateOf(false) }
	var error by remember { mutableStateOf<Int?>(null) }
	/** The server that could not be reached, which the user may still want to save. */
	var refused by remember { mutableStateOf<Server?>(null) }
	/** Without a proxy that is running, the page shows no latency and causes no traffic. */
	val testable = !adding && store.running
	var ping by remember { mutableIntStateOf(0) }
	var latency by remember { mutableStateOf<Test>(Test.Idle) }

	fun fill(server: Server) {
		host.setTextAndPlaceCursorAtEnd(server.host)
		port.setTextAndPlaceCursorAtEnd(server.port)
		key.setTextAndPlaceCursorAtEnd(server.key)
		custom = server.dns != null
		dns.setTextAndPlaceCursorAtEnd(server.dns.orEmpty())
	}

	fun save(server: Server) {
		focus.clearFocus()
		error = null
		if (!server.validKey) {
			error = R.string.server_err_password
			return ui.reject()
		}
		if (server.dns != null && !resolver(server.dns.trim())) {
			error = R.string.server_err_dns
			return ui.reject()
		}
		saving = true
		scope.launch {
			// Without a network there is nothing to test yet. That is only known while it runs.
			val offline = store.running && store.status?.net == false
			if (!offline && refused != server) {
				store.test(server).exceptionOrNull()?.let {
					error = (it as BackendException).problem.reason
					refused = server
					saving = false
					return@launch ui.reject()
				}
			}
			val problem = store.setServer(server)
			saving = false
			if (problem != null) return@launch ui.refuse(problem)
			ui.confirm()
			ui.back()
		}
	}

	val import = rememberImport(ui) {
		fill(it)
		save(it)
	}
	LaunchedEffect(Unit) {
		if (saved != null) return@LaunchedEffect
		val now = store.server()
		saved = now
		if (host.text.isEmpty()) fill(now) else key.setTextAndPlaceCursorAtEnd(now.key)
		if (paste && now.key.isEmpty()) import()
	}
	LaunchedEffect(ping, saved, testable) {
		val now = saved?.takeIf { testable && it.complete } ?: return@LaunchedEffect
		latency = Test.Running
		latency = store.test(now).fold(Test::Done) { Test.Failed((it as BackendException).problem.reason) }
	}
	LaunchedEffect(typed) { if (typed != refused) error = null }

	ListPage(stringResource(if (adding) R.string.setup_server_title else R.string.server_title), ui::back, action = { TopAction(stringResource(R.string.server_import), import) }) {
		if (testable && typed == saved) item(key = "latency") { Latency(latency) { ping++ } }
		item(key = "host") {
			Field(host, R.string.server_address, 0, 3, KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next))
		}
		item(key = "port") {
			Field(port, R.string.server_port, 1, 3, KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Next), DIGITS)
		}
		item(key = "key") {
			SecureTextField(
				// Other services than those for people with disabilities could read it even while it is hidden.
				key, Modifier.fillMaxWidth().heightIn(min = 72.dp).semantics { isSensitiveData = true },
				label = { Text(stringResource(R.string.server_password)) },
				trailingIcon = {
					IconButton({ visible = !visible }, IconButtonDefaults.shapes()) {
						Icon(
							painterResource(if (visible) R.drawable.visibility_f else R.drawable.visibility),
							stringResource(if (visible) R.string.hide_password else R.string.show_password),
						)
					}
				},
				textObfuscationMode = if (visible) TextObfuscationMode.Visible else TextObfuscationMode.Hidden,
				shape = ListItemDefaults.segmentedShapes(2, 3).shape, colors = fieldColors(), contentPadding = FIELD_PADDING,
			)
		}
		if (typed.domain) {
			val count = if (custom) 3 else 2
			item(key = "domain gap") { Spacer(Modifier.height(12.dp)) }
			item(key = "domain") { GroupLabel(stringResource(R.string.server_domain)) }
			item(key = "network dns") { Choice(R.string.dns_network, networkDns(), !custom, 0, count) { custom = false } }
			item(key = "custom dns") { Choice(R.string.dns_custom, null, custom, 1, count) { custom = true } }
			if (custom) item(key = "dns") {
				Field(dns, R.string.dns_server, 2, 3, KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done))
			}
			item(key = "domain note") { Note(R.string.server_domain_note, MaterialTheme.colorScheme.onSurfaceVariant) }
		}
		error?.let { item(key = "error") { Note(it, MaterialTheme.colorScheme.error, Modifier.semantics { liveRegion = LiveRegionMode.Assertive }) } }
		if (adding || typed != saved) item(key = "save") { Save(typed.complete && !saving, saving, refused == typed) { save(typed) } }
	}
}

private val FIELD_PADDING = PaddingValues(16.dp, 14.dp)
private val DIGITS = InputTransformation.maxLengthTrim(5).then(InputTransformation.byValue { old, new -> if (new.all(Char::isDigit)) new else old })

/** Whether it can be asked: not the phone itself, and not one that is only known together with a network. */
private fun resolver(text: String) = InetAddresses.isNumericAddress(text) &&
	InetAddresses.parseNumericAddress(text).run { !isAnyLocalAddress && !isLoopbackAddress && !isLinkLocalAddress && !isMulticastAddress }

private val Problem.reason
	get() = when (this) {
		Problem.UNRESOLVED -> R.string.server_err_resolve
		Problem.UNREACHABLE -> R.string.server_err_connect
		Problem.SILENT -> R.string.server_err_reply
		else -> text ?: R.string.server_err_connect
	}

/** The one that the system asks now. */
@Composable
private fun networkDns(): String {
	val context = LocalContext.current
	val now by produceState<NetworkDns?>(NetworkDns(null, emptyList()), context) { NetworkDns.watch(context).collect { value = it } }
	val dns = now ?: return stringResource(R.string.err_network_title)
	return when {
		dns.name != null -> stringResource(R.string.dns_private, dns.name)
		dns.addresses.isEmpty() -> stringResource(R.string.dns_none)
		else -> dns.addresses.joinToString("\n")
	}
}

@Composable
private fun Choice(title: Int, summary: String?, selected: Boolean, index: Int, count: Int, onClick: () -> Unit) = SegmentedListItem(
	selected, onClick, ListItemDefaults.segmentedShapes(index, count), colors = rowColors(),
	supportingContent = summary?.let { { Text(it) } }, trailingContent = if (selected) ({ Check() }) else null,
) { Text(stringResource(title)) }

@Composable
private fun Field(state: TextFieldState, label: Int, index: Int, count: Int, keyboard: KeyboardOptions, filter: InputTransformation? = null) = TextField(
	state, Modifier.fillMaxWidth().heightIn(min = 72.dp), label = { Text(stringResource(label)) }, inputTransformation = filter,
	keyboardOptions = keyboard, lineLimits = TextFieldLineLimits.SingleLine, shape = ListItemDefaults.segmentedShapes(index, count).shape, colors = fieldColors(), contentPadding = FIELD_PADDING,
)

@Composable
private fun fieldColors(): TextFieldColors = TextFieldDefaults.colors(
	focusedContainerColor = MaterialTheme.colorScheme.surfaceBright, unfocusedContainerColor = MaterialTheme.colorScheme.surfaceBright,
	focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent,
)

@Composable
private fun Note(text: Int, color: Color, modifier: Modifier = Modifier) =
	Text(stringResource(text), modifier.fillMaxWidth().padding(16.dp, 10.dp, 16.dp, 0.dp), color, style = MaterialTheme.typography.bodyMedium)

@Composable
private fun Latency(test: Test, onRetry: () -> Unit) = AnimatedContent(test, Modifier.fillMaxWidth().padding(bottom = 14.dp), label = "latency") { now ->
	Row(Modifier.heightIn(min = 40.dp).padding(horizontal = 8.dp), Arrangement.spacedBy(10.dp), Alignment.CenterVertically) {
		val style = MaterialTheme.typography.bodyLarge
		when (now) {
			Test.Idle -> {}
			Test.Running -> {
				Waiting()
				Text(stringResource(R.string.server_testing), color = MaterialTheme.colorScheme.onSurfaceVariant, style = style)
			}
			is Test.Done -> Text(stringResource(R.string.server_latency, "${now.ms}"), color = MaterialTheme.colorScheme.onSurfaceVariant, style = style)
			is Test.Failed -> {
				Text(stringResource(now.text), Modifier.weight(1f, fill = false), MaterialTheme.colorScheme.error, style = style)
				TextButton(onRetry, ButtonDefaults.shapes()) { Text(stringResource(R.string.try_again)) }
			}
		}
	}
}

@Composable
private fun Save(enabled: Boolean, saving: Boolean, anyway: Boolean, onClick: () -> Unit) = Column(Modifier.padding(top = 18.dp)) {
	val size = ButtonDefaults.MediumContainerHeight
	Button(
		onClick, ButtonDefaults.shapesFor(size), Modifier.fillMaxWidth().heightIn(size), enabled, contentPadding = ButtonDefaults.contentPaddingFor(size),
	) {
		if (saving) Waiting(Modifier.padding(end = 8.dp))
		Text(
			stringResource(if (saving) R.string.server_testing else if (anyway) R.string.save_anyway else R.string.save),
			style = ButtonDefaults.textStyleFor(size),
		)
	}
}

@Composable
private fun Secure() {
	val window = LocalActivity.current?.window ?: return
	DisposableEffect(window) {
		window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
		onDispose { window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
	}
}
