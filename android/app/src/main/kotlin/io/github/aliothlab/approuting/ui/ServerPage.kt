// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.content.ClipboardManager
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
import androidx.compose.foundation.lazy.LazyListScope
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
import androidx.compose.material3.TextFieldLabelPosition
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
import io.github.aliothlab.approuting.core.Failure
import io.github.aliothlab.approuting.core.Import
import io.github.aliothlab.approuting.core.Kind
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Resolver
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.core.Step
import io.github.aliothlab.approuting.core.importServer
import io.github.aliothlab.approuting.core.text
import io.github.aliothlab.approuting.data.NetworkDns
import io.github.aliothlab.approuting.data.Store
import kotlinx.coroutines.launch

/** Only reads the clipboard when it is called. [then] is only called with a valid server. */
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
	data class Failed(val why: Failure) : Test
}

/** Used for adding and editing the server. Screenshots are blocked on this page. */
@Composable
fun ServerPage(ui: Ui, paste: Boolean) {
	Secure()
	val store = ui.store
	val scope = rememberCoroutineScope()
	val focus = LocalFocusManager.current
	val adding = rememberSaveable { store.step == Step.SERVER }
	val now = store.configured
	val host = rememberTextFieldState(now?.host.orEmpty())
	val port = rememberTextFieldState(now?.port?.toString().orEmpty())
	val key = remember { TextFieldState() }
	val dns = rememberTextFieldState(now?.dns?.address.orEmpty())
	/** Whether the resolver for the server address is specified by the user. */
	var custom by rememberSaveable { mutableStateOf(now?.dns != null) }
	val bootstrap = rememberTextFieldState(now?.dns?.bootstrap.orEmpty())
	/** Whether the resolver for the host name of that resolver is specified by the user. */
	var customBootstrap by rememberSaveable { mutableStateOf(now?.dns?.bootstrap != null) }
	val named = custom && store.kind("${dns.text}".trim()) == Kind.NAME
	val typed = Server("${host.text}", "${port.text}", "${key.text}").let {
		if (custom && it.domain) it.copy(dns = Resolver("${dns.text}", if (named && customBootstrap) "${bootstrap.text}" else null)) else it
	}
	/** Null until the key has been read, which can take some time. */
	var saved by remember { mutableStateOf<Server?>(null) }
	val changed = saved != null && typed != saved
	var visible by remember { mutableStateOf(false) }
	var saving by remember { mutableStateOf(false) }
	var error by remember { mutableStateOf<Failure?>(null) }
	/** The server that failed the test. The user may still save it. */
	var refused by remember { mutableStateOf<Server?>(null) }
	/** If the proxy is not running, no latency is displayed and no traffic is generated. */
	val testable = !adding && store.running
	var ping by remember { mutableIntStateOf(0) }
	var latency by remember { mutableStateOf(if (testable) Test.Running else Test.Idle) }

	fun fill(server: Server) {
		host.setTextAndPlaceCursorAtEnd(server.host)
		port.setTextAndPlaceCursorAtEnd(server.port)
		key.setTextAndPlaceCursorAtEnd(server.key)
		custom = server.dns != null
		dns.setTextAndPlaceCursorAtEnd(server.dns?.address.orEmpty())
		customBootstrap = server.dns?.bootstrap != null
		bootstrap.setTextAndPlaceCursorAtEnd(server.dns?.bootstrap.orEmpty())
	}

	fun save(server: Server) {
		focus.clearFocus()
		error = store.wrong(server)?.let(::Failure)
		if (error != null) return ui.reject()
		saving = true
		scope.launch {
			// A test requires a network. Its state is only known while the backend is running.
			val offline = store.running && store.status?.net == false
			if (!offline && refused != server) {
				var result = store.test(server)
				if ((result.exceptionOrNull() as? BackendException)?.problem == Problem.LOCAL && ui.local()) result = store.test(server)
				result.exceptionOrNull()?.let {
					error = (it as BackendException).failure(server.dns)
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
		val server = store.server()
		key.setTextAndPlaceCursorAtEnd(server.key)
		saved = server
		if (paste && server.key.isEmpty()) import()
	}
	LaunchedEffect(ping, saved, testable) {
		val server = saved?.takeIf { testable && it.complete } ?: return@LaunchedEffect
		latency = Test.Running
		latency = store.test(server).fold(Test::Done) { Test.Failed((it as BackendException).failure(server.dns)) }
	}
	LaunchedEffect(typed) { if (typed != refused) error = null }

	ListPage(stringResource(if (adding) R.string.setup_server_title else R.string.server_title), ui::back, action = { TopAction(stringResource(R.string.server_import), import) }) {
		if (testable && !changed) item(key = "latency") { Latency(latency) { ping++ } }
		item(key = "host") {
			Field(host, R.string.server_address, 0, 3, KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next))
		}
		item(key = "port") {
			Field(port, R.string.server_port, 1, 3, KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Next), DIGITS)
		}
		item(key = "key") {
			SecureTextField(
				// Other accessibility services could read the key even while it is hidden.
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
				// The label must not move when the key appears.
				labelPosition = TextFieldLabelPosition.Inside(isAlwaysMinimized = saved == null && !adding),
				textObfuscationMode = if (visible) TextObfuscationMode.Visible else TextObfuscationMode.Hidden,
				shape = ListItemDefaults.segmentedShapes(2, 3).shape, colors = fieldColors(), contentPadding = FIELD_PADDING,
			)
		}
		if (typed.domain) {
			resolver(R.string.server_domain, R.string.dns_custom_summary, custom, dns) { custom = it }
			if (named) resolver(R.string.dns_domain, null, customBootstrap, bootstrap) { customBootstrap = it }
		}
		error?.let { item(key = "error") { Note(it.text(), MaterialTheme.colorScheme.error, Modifier.semantics { liveRegion = LiveRegionMode.Assertive }) } }
		if (adding || changed) item(key = "save") { Save(typed.complete && !saving, saving, refused == typed) { save(typed) } }
	}
}

private val FIELD_PADDING = PaddingValues(16.dp, 14.dp)
private val DIGITS = InputTransformation.maxLengthTrim(5).then(InputTransformation.byValue { old, new -> if (new.all(Char::isDigit)) new else old })

/** Checks that do not require a connection. */
private fun Store.wrong(server: Server) = when {
	!server.validKey -> R.string.server_err_password
	!server.domain || server.dns == null -> null
	kind(server.dns.address.trim()) == Kind.WRONG -> R.string.server_err_dns
	server.dns.bootstrap?.let { plain(it.trim()) } == false -> R.string.dns_err_address
	else -> null
}

private fun BackendException.failure(dns: Resolver?) = when (problem) {
	Problem.UNRESOLVED -> Failure.of(reason, dns)
	Problem.UNREACHABLE -> Failure(R.string.server_err_connect)
	Problem.LOCAL -> Failure(R.string.server_err_local)
	Problem.SILENT -> Failure(R.string.server_err_reply)
	else -> Failure(problem.text ?: R.string.server_err_connect)
}

@Composable
private fun Failure.text() = listOfNotNull(stringResource(title), reason()).joinToString("\n")

/** Selects the resolver for a name: the DNS of the network, or, if [custom], the one in [address]. */
private fun LazyListScope.resolver(title: Int, summary: Int?, custom: Boolean, address: TextFieldState, onChoose: (Boolean) -> Unit) {
	val count = if (custom) 3 else 2
	item(key = "$title gap") { Spacer(Modifier.height(12.dp)) }
	item(key = title) { GroupLabel(stringResource(title)) }
	item(key = "$title network") { Choice(R.string.dns_network, networkDns(), !custom, 0, count) { onChoose(false) } }
	item(key = "$title custom") { Choice(R.string.dns_custom, summary?.let { stringResource(it) }, custom, 1, count) { onChoose(true) } }
	if (custom) item(key = "$title address") {
		Field(address, R.string.dns_server, 2, 3, KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done))
	}
}

/** The resolver that is currently used by the system. */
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
fun Field(state: TextFieldState, label: Int, index: Int, count: Int, keyboard: KeyboardOptions, filter: InputTransformation? = null) = TextField(
	state, Modifier.fillMaxWidth().heightIn(min = 72.dp), label = { Text(stringResource(label)) }, inputTransformation = filter,
	keyboardOptions = keyboard, lineLimits = TextFieldLineLimits.SingleLine, shape = ListItemDefaults.segmentedShapes(index, count).shape, colors = fieldColors(), contentPadding = FIELD_PADDING,
)

@Composable
private fun fieldColors(): TextFieldColors = TextFieldDefaults.colors(
	focusedContainerColor = MaterialTheme.colorScheme.surfaceBright, unfocusedContainerColor = MaterialTheme.colorScheme.surfaceBright,
	focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent,
)

@Composable
fun Note(text: String, color: Color, modifier: Modifier = Modifier) =
	Text(text, modifier.fillMaxWidth().padding(16.dp, 10.dp, 16.dp, 0.dp), color, style = MaterialTheme.typography.bodyMedium)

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
				Text(now.why.text(), Modifier.weight(1f, fill = false), MaterialTheme.colorScheme.error, style = style)
				TextButton(onRetry, ButtonDefaults.shapes()) { Text(stringResource(R.string.try_again)) }
			}
		}
	}
}

@Composable
fun Save(enabled: Boolean, saving: Boolean = false, anyway: Boolean = false, onClick: () -> Unit) =
	WideButton(stringResource(if (saving) R.string.server_testing else if (anyway) R.string.save_anyway else R.string.save), enabled, saving, onClick)

/** The main action of a page or sheet. */
@Composable
fun WideButton(text: String, enabled: Boolean = true, waiting: Boolean = false, onClick: () -> Unit) = Column(Modifier.padding(top = 18.dp)) {
	val size = ButtonDefaults.MediumContainerHeight
	Button(
		onClick, ButtonDefaults.shapesFor(size), Modifier.fillMaxWidth().heightIn(size), enabled, contentPadding = ButtonDefaults.contentPaddingFor(size),
	) {
		if (waiting) Waiting(Modifier.padding(end = 8.dp))
		Text(text, style = ButtonDefaults.textStyleFor(size))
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
