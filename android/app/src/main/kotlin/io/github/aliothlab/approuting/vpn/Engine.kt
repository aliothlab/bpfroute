// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import androidx.annotation.Keep
import io.github.aliothlab.approuting.core.Kind

/** Forwards the traffic, see `engine/src/bridge.rs`. */
interface Engine {
	/** Called by the engine by name. */
	@Keep
	interface Host {
		/** Returns the UID of a socket, or -1. Called on any thread. */
		fun owner(tcp: Boolean, from: ByteArray, fromPort: Int, to: ByteArray, toPort: Int): Int

		/** The result of [state] has changed. Called on any thread. */
		fun changed()
	}

	/** Must be called first, and only once. */
	fun open(host: Host)

	/** Returns false if the policy is invalid. The previous one is kept. */
	fun setPolicy(text: String): Boolean

	/** Validates a resolver and returns the index of its [Kind]. Does not require [open]. */
	fun resolver(text: String): Int

	/** No server is used if [host] is null. [bootstrap] is used if [dns] contains a host name. */
	fun setServer(host: String?, port: Int, key: String?, dns: String?, bootstrap: String?): Boolean

	/** Sets the IP address of the resolver used through the proxy. */
	fun setRemoteDns(address: String): Boolean

	/** Returns the output of `app server test`, see interface.md. Blocks for up to 17 seconds. */
	fun test(host: String, port: Int, key: String, dns: String?, bootstrap: String?): String

	/** Uses the interface [fd] from now on, instead of the previous one. Takes ownership. */
	fun start(fd: Int): Boolean

	fun stop()

	/** Sets the additional prefixes of the local network: `address/length`, separated by spaces. */
	fun setLinks(text: String): Boolean

	/** Called when the phone has changed to another network. */
	fun moved()

	/** `{"server":"ok","reason":null,"troubles":[…]}` */
	fun state(): String

	/** Writes the connections to the socket [fd] until the other end is closed. */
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
