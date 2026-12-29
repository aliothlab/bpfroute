// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Process
import io.github.aliothlab.approuting.app

/**
 * Hears of an app that is uninstalled while the VPN is off, too. Without that it would count as one that
 * the system does not show.
 */
class Removals : BroadcastReceiver() {
	override fun onReceive(context: Context, intent: Intent) {
		if (intent.action != Intent.ACTION_PACKAGE_FULLY_REMOVED) return
		val pending = goAsync()
		context.app.vpn.moved(intent.data!!.schemeSpecificPart, intent.getIntExtra(Intent.EXTRA_UID, Process.INVALID_UID), added = false).invokeOnCompletion { pending.finish() }
	}
}
