// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.app.Service
import android.content.Intent
import io.github.aliothlab.approuting.app

/**
 * Runs beside [Tunnel], and has the VPN started again when the process had to go. The system does not always
 * do that by itself: the interface goes with the process, and when the system hears of that first, it unbinds
 * [Tunnel], fails, and forgets that it was started. Nobody binds this one.
 */
class Keeper : Service() {
	override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
		// null when it is the system that starts it
		if (intent == null) app.vpn.resume()
		return START_STICKY
	}

	override fun onBind(intent: Intent) = null
}
