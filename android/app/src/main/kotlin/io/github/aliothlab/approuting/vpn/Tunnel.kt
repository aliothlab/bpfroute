// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.InetAddresses
import android.net.IpPrefix
import android.net.VpnService
import android.os.ParcelFileDescriptor
import io.github.aliothlab.approuting.MainActivity
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.app

/** Started by the system for always-on VPN, and again if the process was terminated. */
class Tunnel : VpnService() {
	override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
		try {
			startForeground(NOTIFICATION, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
		} catch (_: SecurityException) {
			// the VPN permission was revoked
			stopSelf()
			return START_NOT_STICKY
		}
		app.vpn.open(this)
		return START_STICKY
	}

	override fun onRevoke() = app.vpn.revoked()

	override fun onDestroy() = app.vpn.closed(this)

	/** Null if the VPN permission was revoked. */
	fun establish(shape: Shape): ParcelFileDescriptor? = Builder().run {
		setSession(getString(R.string.app_name))
		setConfigureIntent(open())
		setMtu(MTU)
		setMetered(false)
		addAddress(ADDRESS, 30)
		addAddress(ADDRESS6, 128)
		addDnsServer(RESOLVER)
		addRoute("0.0.0.0", 0)
		addRoute("::", 0)
		if (!shape.lan) for (local in LOCAL) excludeRoute(IpPrefix(InetAddresses.parseNumericAddress(local.substringBefore('/')), local.substringAfter('/').toInt()))
		for (name in shape.only.keys) installed(name) { addAllowedApplication(name) }
		for (name in shape.except.keys) installed(name) { addDisallowedApplication(name) }
		establish()
	}

	private inline fun installed(name: String, add: () -> Unit) = try {
		packageManager.getPackageUid(name, 0)
		add()
	} catch (_: PackageManager.NameNotFoundException) {
	}

	private fun open() = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

	/**
	 * Required for a foreground service. As this app does not request the permission for notifications, it is not
	 * displayed.
	 */
	private fun notification(): Notification {
		getSystemService(NotificationManager::class.java)
			.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.app_name), NotificationManager.IMPORTANCE_MIN))
		return Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.alt_route).setContentIntent(open()).build()
	}

	private companion object {
		const val NOTIFICATION = 1
		const val CHANNEL = "vpn"

		/** Same values as in `engine.rs`. The addresses are reserved for benchmarks, RFC 2544. */
		const val MTU = 9000
		const val ADDRESS = "198.18.0.1"
		const val RESOLVER = "198.18.0.2"
		const val ADDRESS6 = "fd4c:1f0e:7a92::1"

		/**
		 * Addresses that are always local, same as `local()` in `policy.rs`. Others depend on the network, see [links].
		 */
		val LOCAL = listOf(
			"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
			"fc00::/7", "fe80::/10", "ff00::/8",
		)
	}
}
