// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import androidx.annotation.Keep
import io.github.aliothlab.approuting.core.Kind

/** Forwards the traffic: see `engine/src/bridge.rs`. */
interface Engine {
	/** Called by name. */
	@Keep
	interface Host {
		/** The uid of a socket, or -1. Called on any thread. */
		fun owner(tcp: Boolean, from: ByteArray, fromPort: Int, to: ByteArray, toPort: Int): Int

		/** [state] says something else. Called on any thread. */
		fun changed()
	}

	/** Before anything else, and only once. */
	fun open(host: Host)

	/** False when it cannot be read, which leaves the one before. */
	fun setPolicy(text: String): Boolean

	/** How a resolver is written: the number of a [Kind]. Needs no [open]. */
	fun resolver(text: String): Int

	/** Without a [host] there is no server. The [bootstrap] is for a [dns] that has a name. */
	fun setServer(host: String?, port: Int, key: String?, dns: String?, bootstrap: String?): Boolean

	/** The IP address of who answers behind the proxy. */
	fun setRemoteDns(address: String): Boolean

	/** What `app server test` says: interface.md. Takes up to 17 seconds. */
	fun test(host: String, port: Int, key: String, dns: String?, bootstrap: String?): String

	/** Takes over the interface [fd], in place of the one before. */
	fun start(fd: Int): Boolean

	fun stop()

	/** What else is in the local network now: `address/length`, with spaces in between. */
	fun setLinks(text: String): Boolean

	/** The phone is in another network. */
	fun moved()

	/** `{"server":"ok","reason":null,"troubles":[…]}` */
	fun state(): String

	/** Writes the connections into the socket [fd] until its other end is shut. */
	fun follow(fd: Int)

	fun clear()
}

object Native : Engine {
	init {
		System.loadLibrary("engine")
	}

	external override fun open(host: Engine.Host)

	external override fun setPolicy(text: String): Boolean

	external override fun resolver(text: String): Int

	external override fun setServer(host: String?, port: Int, key: String?, dns: String?, bootstrap: String?): Boolean

	external override fun setRemoteDns(address: String): Boolean

	external override fun test(host: String, port: Int, key: String, dns: String?, bootstrap: String?): String

	external override fun start(fd: Int): Boolean

	external override fun stop()

	external override fun setLinks(text: String): Boolean

	external override fun moved()

	external override fun state(): String

	external override fun follow(fd: Int)

	external override fun clear()
}
