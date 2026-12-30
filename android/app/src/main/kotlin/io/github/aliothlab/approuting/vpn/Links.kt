// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.net.InetAddresses
import android.net.IpPrefix
import android.net.LinkProperties
import java.net.InetAddress

/** Destination of a route, and whether it uses a gateway. */
data class Way(val to: IpPrefix, val routed: Boolean)

/**
 * Addresses that belong to the local network only in the current network, as defined by Android:
 * https://developer.android.com/privacy-and-security/local-network-definition. Cellular networks have none, as
 * 100.64.0.0/10 belongs to the carrier there.
 */
fun links(own: Map<InetAddress, Int>, ways: List<Way>, cellular: Boolean): Set<IpPrefix> {
	if (cellular) return emptySet()
	val near = ways.filter { (to, routed) -> !routed || own.keys.any(to::contains) }.map(Way::to)
	return (own.map { (address, length) -> IpPrefix(address, length) } + near).filterTo(HashSet()) { it.prefixLength > 0 } + SHARED
}

fun LinkProperties.links(cellular: Boolean) = links(linkAddresses.associate { it.address to it.prefixLength }, routes.map { Way(it.destination, it.hasGateway()) }, cellular)

/** RFC 6598 */
private val SHARED = IpPrefix(InetAddresses.parseNumericAddress("100.64.0.0"), 10)
