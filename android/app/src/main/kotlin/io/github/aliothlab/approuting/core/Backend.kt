// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import android.content.Intent
import kotlinx.coroutines.flow.Flow

enum class Mode { VPN, BPF }

/** Options other than routes, with their names in the interface of the module. */
enum class Setting(val word: String) { NETWORK_CHECK("network-check") }

/**
 * Only contains what can be changed: the available switches, and [remoteDns], the resolver used through the proxy,
 * unless it is null.
 */
data class Options(val switches: Map<Setting, Boolean> = emptyMap(), val remoteDns: String? = null)

/** Routes the traffic: the module, or this app as a VPN. Failures are thrown as [BackendException]. */
interface Backend {
	/** Whether [packages] returns the apps of all users, and not only those of the current user that are visible to this app. */
	val seesAll: Boolean

	/** Whether an app can access the local network without a direct route. Otherwise [Route.LAN] blocks it. */
	val opensLan: Boolean

	/**
	 * Same as [state], after ensuring that the backend is installed and matches this app. With [install], it is also
	 * installed if the user has removed it or a previous attempt has failed. [began] is called if this takes a while.
	 */
	suspend fun prepare(install: Boolean = false, began: () -> Unit = {}): Status = state()

	suspend fun state(): Status

	/** Enables the module again after the user has disabled or removed it elsewhere. */
	suspend fun restore() {}

	/** Reboots the phone. */
	suspend fun restart() {}

	/** [from] is the last known state. */
	fun states(from: Status? = null): Flow<Status?>

	suspend fun routes(): Routes

	suspend fun setRoutes(routes: Routes)

	/** The [routes] that the other mode has to use while this one is still running. */
	fun meanwhile(routes: Routes) = routes

	suspend fun server(): Configured?

	/** The server key, or empty. */
	suspend fun key(): String

	suspend fun setServer(server: Server)

	/** Takes over a configuration that was not created by this app. */
	suspend fun adopt() {}

	/** Sends a request through [server] and returns the time in milliseconds. */
	suspend fun test(server: Server): Int

	suspend fun options(): Options

	suspend fun set(setting: Setting, on: Boolean) {}

	/** [address] is an IP address. */
	suspend fun setRemoteDns(address: String)

	/**
	 * A system dialog that the user must confirm before [start], or null. Requesting it stops the VPN of another app.
	 */
	fun consent(): Intent? = null

	suspend fun start()

	suspend fun stop()

	/** Receives the list of [apps] from the other mode, before the routes are set. */
	suspend fun learn(apps: List<Installed>) {}

	/** Includes apps that the system does not show to this app, if they are known. */
	suspend fun packages(): List<Installed>

	suspend fun rules(): Rules

	/** The lines parsed by [Flows]. */
	fun flows(): Flow<String>

	suspend fun clearFlows()
}
