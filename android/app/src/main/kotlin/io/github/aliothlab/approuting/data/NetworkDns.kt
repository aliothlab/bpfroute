// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.data

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow

/** Whom the system asks in the network that the phone is in: [name] over TLS, or else [addresses] in this order. */
data class NetworkDns(val name: String?, val addresses: List<String>) {
	companion object {
		/** That network, even if a VPN goes over it. */
		val BELOW: NetworkRequest = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()

		/** `MAXNS` in the system's resolver: it does not ask more than these. */
		private const val MOST = 4

		/** Null while there is no network. */
		fun watch(context: Context): Flow<NetworkDns?> = callbackFlow {
			val connectivity = context.getSystemService(ConnectivityManager::class.java)
			val callback = object : ConnectivityManager.NetworkCallback() {
				override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
					trySend(NetworkDns(properties))
				}

				override fun onLost(network: Network) {
					trySend(null)
				}
			}
			if (connectivity.activeNetwork == null) send(null)
			connectivity.registerBestMatchingNetworkCallback(BELOW, callback, Handler(Looper.getMainLooper()))
			awaitClose { connectivity.unregisterNetworkCallback(callback) }
		}
	}

	private constructor(p: LinkProperties) : this(p.privateDnsServerName, p.dnsServers.take(MOST).map { it.hostAddress!!.substringBefore('%') })
}
