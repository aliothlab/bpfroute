// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.app.Service
import android.content.Intent
import io.github.aliothlab.approuting.app

/**
 * Restarts the VPN after the process was terminated. The system does not always restart [Tunnel]: the interface is
 * removed with the process, and if the system processes this event first, it tries to unbind [Tunnel], fails, and
 * discards the information that it was started. This service is not bound, and therefore not affected.
 */
class Keeper : Service() {
	override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
		// null if started by the system
		if (intent == null) app.vpn.resume()
		return START_STICKY
	}

	override fun onBind(intent: Intent) = null
}
