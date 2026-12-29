// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import androidx.annotation.StringRes
import io.github.aliothlab.approuting.R

/** What is still missing before the main switch can be used. */
enum class Step { MODE, SERVER }

enum class Look { ON, OFF, WAIT, OFFLINE, ERROR }

enum class Remedy(@param:StringRes val label: Int) {
	SERVER(R.string.err_server_action), RETRY(R.string.try_again), RESUME(R.string.err_switch_action), RECONNECT(R.string.err_vpn_action)
}

/** What the home page and the Quick Settings tile say. */
data class Home(val look: Look, @param:StringRes val title: Int, @param:StringRes val body: Int? = null, val remedy: Remedy? = null)

/**
 * [asked] is what the user last asked for, while the module is still doing it. [fresh] is true until
 * routing is turned on for the first time.
 */
fun home(step: Step?, status: Status?, problem: Problem?, asked: Boolean?, routes: Routes, fresh: Boolean = false, changing: Boolean = false): Home {
	val off = if (fresh) Home(Look.OFF, R.string.setup_ready_title, if (routes == Routes()) R.string.setup_ready_body else null)
	else Home(Look.OFF, R.string.status_off, if (status?.guard == Guard.BLOCKING) R.string.off_blocked_body else if (routes.apps.values.any(Route::denies)) R.string.off_rules_body else null)
	return when {
		changing -> Home(Look.WAIT, R.string.status_switching)
		step == Step.MODE -> Home(Look.OFF, R.string.setup_mode_title)
		asked == true -> Home(Look.WAIT, R.string.status_connecting)
		problem != null -> problem.home()
		step == Step.SERVER -> Home(Look.OFF, R.string.setup_server_title)
		asked == false -> off
		else -> when (status?.run) {
			null, Run.OFF -> off
			Run.STARTING -> Home(Look.WAIT, R.string.status_connecting)
			Run.ON -> status.running()
			Run.HOLD -> Home(Look.ERROR, R.string.err_switch_title, R.string.err_switch_body, Remedy.RESUME)
			Run.BAD -> Problem.CONFIG.home()
			Run.DOWN -> Problem.DOWN.home()
			Run.REVOKED -> Problem.CONSENT.home()
		}
	}
}

private fun Status.running() = when {
	!net -> Home(Look.OFFLINE, R.string.err_network_title, R.string.err_network_body)
	server == Health.UNRESOLVED -> Home(Look.ERROR, R.string.server_err_resolve, R.string.err_server_body, Remedy.SERVER)
	server == Health.UNREACHABLE -> Home(Look.ERROR, R.string.err_server_title, R.string.err_server_body, Remedy.SERVER)
	server == Health.SILENT -> Home(Look.ERROR, R.string.err_reply_title, R.string.err_reply_body, Remedy.SERVER)
	else -> Home(Look.ON, R.string.status_on, R.string.private_dns_body.takeIf { privateDns })
}

private fun Problem.home() = when (this) {
	Problem.ROOT -> Home(Look.ERROR, R.string.err_root_title, R.string.err_root_body, Remedy.RETRY)
	Problem.DOWN -> Home(Look.ERROR, R.string.err_module_title, R.string.err_module_body, Remedy.RETRY)
	Problem.CONFIG -> Home(Look.ERROR, R.string.err_config_title, R.string.err_config_body, Remedy.RETRY)
	Problem.CONSENT -> Home(Look.ERROR, R.string.err_vpn_title, null, Remedy.RECONNECT)
	else -> Home(Look.ERROR, R.string.err_start_title, text, Remedy.RETRY)
}

/** Why a mode cannot be used. */
@get:StringRes
val Problem.text: Int?
	get() = when (this) {
		Problem.ROOT -> R.string.mode_err_root
		Problem.MISSING -> R.string.mode_err_no_module
		Problem.OLD_MODULE -> R.string.mode_err_old_module
		Problem.OLD_APP -> R.string.mode_err_old_app
		Problem.KERNEL -> R.string.mode_err_kernel
		Problem.CUSTOM -> R.string.mode_err_custom
		Problem.CONFIG -> R.string.err_config_body
		Problem.DOWN -> R.string.err_module_title
		Problem.ALWAYS_ON -> R.string.mode_err_always_on
		else -> null
	}
