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

/**
 * DNS settings of the current network: Private DNS with the host name [name], or else [addresses], in the order in
 * which they are used.
 */
data class NetworkDns(val name: String?, val addresses: List<String>) {
	companion object {
		/** The current network without a VPN. */
		val BELOW: NetworkRequest = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()

		/** `MAXNS` of the system resolver: further ones are ignored. */
		private const val MOST = 4

		/** Null if there is no network. */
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
