// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Process
import io.github.aliothlab.approuting.app

/**
 * Detects uninstalled apps, also while the VPN is off. Otherwise they would be treated as apps that are not visible.
 */
class Removals : BroadcastReceiver() {
	override fun onReceive(context: Context, intent: Intent) {
		if (intent.action != Intent.ACTION_PACKAGE_FULLY_REMOVED) return
		val pending = goAsync()
		context.app.vpn.moved(intent.data!!.schemeSpecificPart, intent.getIntExtra(Intent.EXTRA_UID, Process.INVALID_UID), added = false).invokeOnCompletion { pending.finish() }
	}
}
