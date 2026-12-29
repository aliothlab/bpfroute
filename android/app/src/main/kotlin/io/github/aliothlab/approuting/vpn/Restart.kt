// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.aliothlab.approuting.app

/** Goes on after the phone has restarted, or the app was updated. */
class Restart : BroadcastReceiver() {
	override fun onReceive(context: Context, intent: Intent) {
		if (intent.action in setOf(Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED)) context.app.vpn.resume()
	}
}
