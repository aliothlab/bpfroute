// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import androidx.annotation.Keep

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

	/** Without a [host] there is no server. */
	fun setServer(host: String?, port: Int, key: String?, dns: String?): Boolean

	/** Milliseconds, or one of the negative numbers below. Takes up to 20 seconds. */
	fun test(host: String, port: Int, key: String, dns: String?): Int

	/** Takes over the interface [fd], in place of the one before. */
	fun start(fd: Int): Boolean

	fun stop()

	/** The phone is in another network. */
	fun moved()

	/** `{"server":"ok","troubles":[…]}` */
	fun state(): String

	/** Writes the connections into the socket [fd] until its other end is shut. */
	fun follow(fd: Int)

	fun clear()

	companion object {
		const val UNRESOLVED = -2
		const val UNREACHABLE = -3
		const val SILENT = -4
	}
}

object Native : Engine {
	init {
		System.loadLibrary("engine")
	}

	external override fun open(host: Engine.Host)

	external override fun setPolicy(text: String): Boolean

	external override fun setServer(host: String?, port: Int, key: String?, dns: String?): Boolean

	external override fun test(host: String, port: Int, key: String, dns: String?): Int

	external override fun start(fd: Int): Boolean

	external override fun stop()

	external override fun moved()

	external override fun state(): String

	external override fun follow(fd: Int)

	external override fun clear()
}
