// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.Manifest
import android.content.Intent
import android.content.res.Resources
import android.net.Uri
import android.os.SystemClock
import android.provider.Settings
import android.view.HapticFeedbackConstants
import android.view.View
import androidx.annotation.StringRes
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.runtime.Composable
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.core.App
import io.github.aliothlab.approuting.core.Failure
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Routes
import io.github.aliothlab.approuting.core.Setting
import io.github.aliothlab.approuting.core.critical
import io.github.aliothlab.approuting.core.text
import io.github.aliothlab.approuting.data.AppList
import io.github.aliothlab.approuting.data.Store
import java.io.Serializable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/** What lies over the page. */
sealed interface Overlay : Serializable {
	data object Language : Overlay
	data object Modes : Overlay
	data object RemoteDns : Overlay
	data class RouteOf(val uids: Set<Int>) : Overlay
	/** The components in [critical] would no longer connect directly. No [uids] means the default route. */
	data class Confirm(val uids: Set<Int>, val route: Route?, val critical: Set<Int>) : Overlay
}

/** What the pages share: where the user is, and the changes that several pages can make. */
class Ui(
	val store: Store,
	val scope: CoroutineScope,
	val snacks: SnackbarHostState,
	private val view: View,
	private val resources: Resources,
	stack: MutableState<List<Page>>,
	overlay: MutableState<Overlay?>,
	/** Puts a question of the system to the user. True for yes. */
	private val ask: suspend (Intent) -> Boolean,
	/** As [ask], for a permission. */
	private val request: suspend (String) -> Boolean,
	/** Shows a page of the system, until the user is back. */
	val visit: suspend (Intent) -> Unit,
) {
	var stack by stack
		private set
	var overlay by overlay

	fun open(page: Page) {
		if (stack.last() != page) stack = stack + page
	}

	fun back() {
		if (stack.size > 1) stack = stack.dropLast(1)
	}

	fun tick() = view.performHapticFeedback(HapticFeedbackConstants.SEGMENT_TICK).let {}

	fun confirm() = view.performHapticFeedback(HapticFeedbackConstants.CONFIRM).let {}

	fun reject() = view.performHapticFeedback(HapticFeedbackConstants.REJECT).let {}

	fun say(@StringRes text: Int, undo: (suspend () -> Unit)? = null) = say(resources.getString(text), undo)

	fun say(text: String, undo: (suspend () -> Unit)? = null) {
		snacks.currentSnackbarData?.dismiss()
		scope.launch {
			// One with a button stays until it is dismissed, unless told otherwise.
			val answer = if (undo == null) snacks.showSnackbar(text) else snacks.showSnackbar(text, resources.getString(R.string.undo), duration = SnackbarDuration.Long)
			if (answer == SnackbarResult.ActionPerformed) undo?.invoke()
		}
	}

	fun refuse(problem: Problem?) {
		reject()
		say(
			when (problem) {
				Problem.ROOT -> R.string.root_needed
				else -> problem?.text ?: R.string.change_failed
			},
		)
	}

	fun attempt(change: suspend () -> Problem?) = scope.launch { change()?.let(::refuse) }.let {}

	/** False when the user, or the system, does not allow the VPN that [mode] needs. */
	suspend fun allowed(mode: Mode? = store.mode): Boolean {
		val question = store.consent(mode) ?: return true
		val began = SystemClock.uptimeMillis()
		if (ask(question)) return true
		// Nobody answers that fast: the system did not even ask, because it keeps another VPN on.
		if (SystemClock.uptimeMillis() - began < READING) {
			reject()
			say(R.string.err_always_on)
		}
		return false
	}

	/** Asks for the list of apps where the user decides who may see it. Once refused, only the system's settings can change it. */
	suspend fun list(settings: Boolean = false) {
		if (store.blind && request(AppList.PERMISSION, settings)) store.loadApps()
	}

	/** Asks for the way to a server in the local network. */
	suspend fun local() = request(Manifest.permission.ACCESS_LOCAL_NETWORK, settings = true)

	private suspend fun request(permission: String, settings: Boolean): Boolean {
		val began = SystemClock.uptimeMillis()
		if (request(permission)) return true
		if (settings && SystemClock.uptimeMillis() - began < READING) view.context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", view.context.packageName, null)))
		return false
	}

	fun turn(on: Boolean) = scope.launch { if (!on || allowed()) store.switch(on) }.let {}

	fun apps(uids: Set<Int>) = store.apps.orEmpty().filter { it.uid in uids }

	/** Sets [route] for [uids], or the default route when there are none. Asks first when calls could be affected. */
	fun change(uids: Set<Int>, route: Route?, sure: Boolean = false) {
		val old = store.routes
		val chosen = apps(uids)
		val new = if (uids.isEmpty()) old.copy(default = route ?: return) else old.with(chosen, route)
		val critical = store.apps.orEmpty().critical(old, new)
		overlay = if (critical.isNotEmpty() && !sure) Overlay.Confirm(uids, route, critical.mapTo(HashSet(), App::uid)) else null
		if (overlay == null && new != old) scope.launch { apply(old, new, uids) }
	}

	fun set(setting: Setting, on: Boolean) {
		scope.launch { store.set(setting, on)?.let(::refuse) }
	}

	private suspend fun apply(old: Routes, new: Routes, uids: Set<Int>) {
		confirm()
		store.setRoutes(new)?.let { return refuse(it) }
		val undo: suspend () -> Unit = { store.setRoutes(old)?.let(::refuse) }
		val count = apps(uids).count { old.own(it) != new.own(it) }
		val one = apps(uids).singleOrNull()
		say(
			when {
				uids.isEmpty() -> resources.getString(R.string.default_changed, resources.getString(new.default.label))
				one != null -> resources.getString(R.string.app_changed, one.label, resources.getString(new.own(one)?.label ?: R.string.route_default))
				else -> resources.getQuantityString(R.plurals.bulk_changed, count, count)
			},
			undo,
		)
	}

	private companion object {
		const val READING = 400L
	}
}

/** Which step has failed, and at whom. No line ends after `tls://`. */
@Composable
fun Failure.reason() = cause?.let { stringResource(it, who?.replace("//", "//\u2060") ?: stringResource(R.string.dns_network)) }

val Mode.label
	@StringRes get() = when (this) {
		Mode.VPN -> R.string.mode_vpn
		Mode.BPF -> R.string.mode_bpf
	}

val Route.label
	@StringRes get() = when (this) {
		Route.PROXY -> R.string.route_proxy
		Route.DIRECT -> R.string.route_direct
		Route.LAN -> R.string.route_lan
		Route.BLOCK -> R.string.route_reject
	}
