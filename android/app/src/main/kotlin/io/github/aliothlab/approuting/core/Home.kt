// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import androidx.annotation.StringRes
import io.github.aliothlab.approuting.R

/** What is still missing before the main switch can be used. It is [LOADING] until the backend has said what there is. */
enum class Step { MODE, LOADING, SERVER }

enum class Look { ON, OFF, WAIT, OFFLINE, ERROR }

enum class Remedy(@param:StringRes val label: Int) {
	SERVER(R.string.err_server_action), RETRY(R.string.try_again), RESUME(R.string.err_switch_action), RECONNECT(R.string.err_vpn_action),
	INSTALL(R.string.install), REINSTALL(R.string.try_again), RESTORE(R.string.restore), RESTART(R.string.restart),
	LOCAL(R.string.grant)
}

/** What the home page and the Quick Settings tile say. [failure] says more than [body] could. */
data class Home(val look: Look, @param:StringRes val title: Int, @param:StringRes val body: Int? = null, val remedy: Remedy? = null, val failure: Failure? = null)

/**
 * [asked] is what the user last asked for, while the module is still doing it. [fresh] is true until
 * routing is turned on for the first time. With [privateDns] the system asks a resolver that the user
 * chose, and does not say for which app.
 */
fun home(step: Step?, status: Status?, problem: Problem?, asked: Boolean?, routes: Routes, fresh: Boolean = false, changing: Boolean = false, installing: Boolean = false, dns: Resolver? = null, privateDns: Boolean = false): Home {
	val off = if (fresh) Home(Look.OFF, R.string.setup_ready_title, if (routes == Routes()) R.string.setup_ready_body else null)
	else Home(Look.OFF, R.string.status_off, if (status?.guard == Guard.BLOCKING) R.string.off_blocked_body else if (routes.apps.values.any(Route::denies)) R.string.off_rules_body else null)
	return when {
		changing -> Home(Look.WAIT, R.string.status_switching)
		step == Step.MODE -> Home(Look.OFF, R.string.setup_mode_title)
		installing -> Home(Look.WAIT, R.string.status_installing)
		asked == true -> Home(Look.WAIT, R.string.status_connecting)
		status?.run == Run.DOWN && (problem == Problem.DOWN || problem == null && step == null) -> status.down()
		problem != null -> problem.home()
		step == Step.LOADING -> Home(Look.WAIT, R.string.status_loading)
		step == Step.SERVER -> Home(Look.OFF, R.string.setup_server_title)
		asked == false -> off
		else -> when (status?.run) {
			null, Run.OFF -> off
			Run.STARTING -> Home(Look.WAIT, R.string.status_connecting)
			Run.ON -> status.running(dns, privateDns)
			Run.HOLD -> Home(Look.ERROR, R.string.err_switch_title, R.string.err_switch_body, Remedy.RESUME)
			Run.BAD -> Problem.CONFIG.home()
			Run.DOWN -> status.down()
			Run.REVOKED -> Problem.CONSENT.home()
		}
	}
}

private fun Status.running(dns: Resolver?, privateDns: Boolean) = when {
	!net -> Home(Look.OFFLINE, R.string.err_network_title, R.string.err_network_body)
	server == Health.UNRESOLVED -> Failure.of(reason, dns).let { Home(Look.ERROR, it.title, R.string.err_server_body, Remedy.SERVER, it) }
	server == Health.UNREACHABLE && reason == Reason.LOCAL -> Home(Look.ERROR, R.string.err_server_title, R.string.server_err_local, Remedy.LOCAL)
	server == Health.UNREACHABLE -> Home(Look.ERROR, R.string.err_server_title, R.string.err_server_body, Remedy.SERVER)
	server == Health.SILENT -> Home(Look.ERROR, R.string.err_reply_title, R.string.err_reply_body, Remedy.SERVER)
	kept == Kept.DISABLED -> Home(Look.ON, R.string.status_on, R.string.on_disabled_body, Remedy.RESTORE)
	kept == Kept.REMOVED -> Home(Look.ON, R.string.status_on, R.string.on_removed_body, Remedy.RESTORE)
	kept == Kept.RESTART -> Home(Look.ON, R.string.status_on, R.string.on_restart_body, Remedy.RESTART)
	stale -> Home(Look.ON, R.string.status_on, R.string.on_stale_body, Remedy.REINSTALL)
	else -> Home(Look.ON, R.string.status_on, R.string.private_dns_body.takeIf { privateDns })
}

private fun Status.down() = when (kept) {
	Kept.DISABLED, Kept.REMOVED -> Home(Look.ERROR, R.string.err_module_title, R.string.err_module_body, Remedy.RESTORE)
	else -> Home(Look.OFF, R.string.restart_title, R.string.restart_body, Remedy.RESTART)
}

private fun Problem.home() = when (this) {
	Problem.ROOT -> Home(Look.ERROR, R.string.err_root_title, R.string.err_root_body, Remedy.RETRY)
	Problem.MISSING -> Home(Look.ERROR, R.string.err_no_module, R.string.err_module_body, Remedy.INSTALL)
	Problem.KERNELSU, Problem.LATE_LOAD, Problem.INSTALL, Problem.FOREIGN -> Home(Look.ERROR, R.string.err_install, text.takeIf { it != R.string.err_install }, Remedy.REINSTALL)
	Problem.DOWN -> Home(Look.OFF, R.string.restart_title, R.string.restart_body, Remedy.RESTART)
	Problem.CONFIG -> Home(Look.ERROR, R.string.err_config_title, R.string.err_config_body, Remedy.RETRY)
	Problem.CONSENT -> Home(Look.ERROR, R.string.err_vpn_title, null, Remedy.RECONNECT)
	else -> Home(Look.ERROR, R.string.err_start_title, text, Remedy.RETRY)
}

/** Why a mode cannot be used. */
@get:StringRes
val Problem.text: Int?
	get() = when (this) {
		Problem.ROOT -> R.string.mode_err_root
		Problem.MISSING -> R.string.err_no_module
		Problem.KERNELSU -> R.string.mode_err_kernelsu
		Problem.LATE_LOAD -> R.string.mode_err_late_load
		Problem.INSTALL, Problem.FOREIGN -> R.string.err_install
		Problem.RESTART -> R.string.mode_err_restart
		Problem.KERNEL -> R.string.mode_err_kernel
		Problem.CUSTOM -> R.string.mode_err_custom
		Problem.CONFIG -> R.string.err_config_body
		Problem.DOWN -> R.string.restart_title
		Problem.ALWAYS_ON -> R.string.mode_err_always_on
		else -> null
	}
