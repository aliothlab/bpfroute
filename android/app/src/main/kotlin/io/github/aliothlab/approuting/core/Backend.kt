// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import android.content.Intent
import kotlinx.coroutines.flow.Flow

enum class Mode { VPN, BPF }

/** What the module lets the user turn on and off besides the routes, by its name for it. */
enum class Setting(val word: String) { LAN("lan"), NETWORK_CHECK("network-check") }

/** Only what can be changed: the switches that are there, and [remoteDns], who answers behind the proxy, unless it is null. */
data class Options(val switches: Map<Setting, Boolean> = emptyMap(), val remoteDns: String? = null)

/** What does the routing: the module, or this app as a VPN. Whatever fails throws a [BackendException]. */
interface Backend {
	/**
	 * As [state], once what does the routing is there and goes with this app. [install] puts it back if
	 * the user has removed it, and tries again what has failed. [began] is called if that takes a while.
	 */
	suspend fun prepare(install: Boolean = false, began: () -> Unit = {}): Status = state()

	suspend fun state(): Status

	/** Takes back that the user has turned it off elsewhere. */
	suspend fun restore() {}

	/** Restarts the phone. */
	suspend fun restart() {}

	/** Goes on from what is known. */
	fun states(from: Status? = null): Flow<Status?>

	suspend fun routes(): Routes

	suspend fun setRoutes(routes: Routes)

	suspend fun server(): Configured?

	/** The server's key, or nothing when there is none. */
	suspend fun key(): String

	suspend fun setServer(server: Server)

	/** Takes over what was configured without this app. */
	suspend fun adopt() {}

	/** Milliseconds for one real request through [server]. */
	suspend fun test(server: Server): Int

	suspend fun options(): Options

	suspend fun set(setting: Setting, on: Boolean) {}

	/** An IP address. */
	suspend fun setRemoteDns(address: String)

	/** What the user has to answer before [start], or null. Asking for it ends the VPN of another app. */
	fun consent(): Intent? = null

	suspend fun start()

	suspend fun stop()

	/** Takes over which [apps] there are from the other mode, before the routes. */
	suspend fun learn(apps: List<Installed>) {}

	/** Also what the system does not show to this app, as far as it is known. */
	suspend fun packages(): List<Installed>

	suspend fun rules(): Rules

	/** The lines that [Flows] reads. */
	fun flows(): Flow<String>

	suspend fun clearFlows()
}
