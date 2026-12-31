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
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/** Dialogs and sheets above the page. */
sealed interface Overlay : Serializable {
	data object Language : Overlay
	data object Modes : Overlay
	data object RemoteDns : Overlay
	data object DefaultRoute : Overlay
	data class RouteOf(val uids: Set<Int>) : Overlay
	/** The components in [critical] would lose network access. An empty [uids] means the default route. */
	data class Confirm(val uids: Set<Int>, val route: Route?, val critical: Set<Int>) : Overlay
}

/** State and actions shared by the pages. */
class Ui(
	val store: Store,
	val scope: CoroutineScope,
	val snacks: SnackbarHostState,
	private val view: View,
	private val resources: Resources,
	stack: MutableState<List<Page>>,
	overlay: MutableState<Overlay?>,
	leaving: MutableState<CompletableDeferred<Boolean>?>,
	/** Starts a system dialog and returns whether the user has confirmed it. */
	private val ask: suspend (Intent) -> Boolean,
	/** Same as [ask], for a permission. */
	private val request: suspend (String) -> Boolean,
	/** Opens a system page and returns when the user is back. */
	private val visit: suspend (Intent) -> Unit,
) {
	var stack by stack
		private set
	var overlay by overlay

	/** Receives whether the user agrees to turn off always-on VPN. Also displayed after the sheet was closed. */
	var leaving by leaving
		private set

	fun open(page: Page) {
		if (stack.last() != page) stack = stack + page
	}

	fun back() {
		if (stack.size > 1) stack = stack.dropLast(1)
	}

	fun closeRemoved() {
		stack = stack.filterNot { page -> page.uid?.let(store::removed) == true }
	}

	fun tick() = view.performHapticFeedback(HapticFeedbackConstants.SEGMENT_TICK).let {}

	fun confirm() = view.performHapticFeedback(HapticFeedbackConstants.CONFIRM).let {}

	fun reject() = view.performHapticFeedback(HapticFeedbackConstants.REJECT).let {}

	fun say(@StringRes text: Int, undo: (suspend () -> Unit)? = null) = say(resources.getString(text), undo)

	fun say(text: String, undo: (suspend () -> Unit)? = null) {
		snacks.currentSnackbarData?.dismiss()
		scope.launch {
			// Messages with a button remain until they are dismissed, unless specified otherwise.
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

	/** Requests the VPN permission if [mode] requires it. Returns false if it is denied by the user or the system. */
	suspend fun allowed(mode: Mode? = store.mode): Boolean {
		val question = store.consent(mode) ?: return true
		val began = SystemClock.uptimeMillis()
		if (ask(question)) return true
		// The user cannot respond this quickly: the system did not show the dialog, because another VPN is always on.
		if (SystemClock.uptimeMillis() - began < READING) {
			reject()
			say(R.string.err_always_on)
		}
		return false
	}

	/** Lets the user turn off always-on VPN in the system settings. Returns false if the user has declined. */
	suspend fun leaveVpn(): Boolean {
		val answer = CompletableDeferred<Boolean>()
		leaving = answer
		try {
			if (!answer.await()) return false
		} finally {
			leaving = null
		}
		visit(Intent(Settings.ACTION_VPN_SETTINGS))
		return true
	}

	/**
	 * Requests the permission for the list of apps, if it exists. After it was denied, it can only be granted in the
	 * system settings.
	 */
	suspend fun list(settings: Boolean = false) {
		if (store.blind && request(AppList.PERMISSION, settings)) store.loadApps()
	}

	/** Requests the permission for a server in the local network. */
	suspend fun local() = request(Manifest.permission.ACCESS_LOCAL_NETWORK, settings = true)

	private suspend fun request(permission: String, settings: Boolean): Boolean {
		val began = SystemClock.uptimeMillis()
		if (request(permission)) return true
		if (settings && SystemClock.uptimeMillis() - began < READING) view.context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", view.context.packageName, null)))
		return false
	}

	fun turn(on: Boolean) = scope.launch { if (!on || allowed()) store.switch(on) }.let {}

	fun apps(uids: Set<Int>) = store.apps.orEmpty().filter { it.uid in uids }

	/**
	 * Sets [route] for [uids], or the default route if there are none. Asks for confirmation before changing the
	 * default route, and if calls could be affected.
	 */
	fun change(uids: Set<Int>, route: Route?, sure: Boolean = false) {
		val old = store.routes
		val chosen = apps(uids)
		val new = if (uids.isEmpty()) old.copy(default = route ?: return) else old.with(chosen, route)
		val critical = store.apps.orEmpty().critical(old, new)
		overlay = if (!sure && (critical.isNotEmpty() || uids.isEmpty())) Overlay.Confirm(uids, route, critical.mapTo(HashSet(), App::uid)) else null
		if (overlay == null && new != old) scope.launch { apply(old, new, uids) }
	}

	fun allowLan(uids: Set<Int>, on: Boolean) = attempt { store.setRoutes(store.routes.withLan(apps(uids), on)) }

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

/** Describes which step has failed with which resolver. No line break after `tls://`. */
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
		Route.BLOCK -> R.string.route_block
	}
