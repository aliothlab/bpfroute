// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import android.content.Intent
import io.github.aliothlab.approuting.core.Backend
import io.github.aliothlab.approuting.core.BackendException
import io.github.aliothlab.approuting.core.Configured
import io.github.aliothlab.approuting.core.Guard
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Options
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.REMOTE_DNS
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Routes
import io.github.aliothlab.approuting.core.Rules
import io.github.aliothlab.approuting.core.Run
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.core.Setting
import io.github.aliothlab.approuting.core.Status
import io.github.aliothlab.approuting.vpn.Plan
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asFlow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import org.junit.Assert.assertEquals

/** The VPN mode without the system API. */
class FakeVpn : Backend {
	override val seesAll = false
	val status = MutableStateFlow(Status(null, Run.OFF, guard = Guard.NONE))
	val asked = mutableListOf<String>()
	var routes = Routes()
	var server: Server? = null
	var remoteDns = REMOTE_DNS
	var bypass = false
	/** Why the server cannot be resolved or reached. */
	var failure: BackendException? = null
	var question: Intent? = null

	/** Completes when the key can be read. */
	var decrypted = CompletableDeferred(Unit)
	var lines = listOf(FakeModule.HELLO, FakeModule.NOW)

	override suspend fun state() = status.value

	override fun states(from: Status?): Flow<Status?> = status

	override suspend fun routes() = routes

	override suspend fun setRoutes(routes: Routes) {
		this.routes = routes
	}

	override fun meanwhile(routes: Routes) =
		if (status.value.guarded) routes.copy(apps = routes.apps + ("io.github.aliothlab.approuting@0" to Route.DIRECT)) else routes

	override suspend fun server() = server?.let { Configured(it.host, it.port.toInt(), dns = it.dns) }

	override suspend fun key(): String {
		decrypted.await()
		return server?.key.orEmpty()
	}

	override suspend fun setServer(server: Server) {
		this.server = server
	}

	override suspend fun options() = Options(mapOf(Setting.LAN to bypass), remoteDns)

	override suspend fun set(setting: Setting, on: Boolean) {
		assertEquals(Setting.LAN, setting)
		bypass = on
	}

	override suspend fun setRemoteDns(address: String) {
		remoteDns = address
	}

	override suspend fun test(server: Server): Int {
		asked += listOfNotNull("test", server.dns?.address, server.dns?.bootstrap).joinToString(" ")
		failure?.let { throw it }
		return 42
	}

	override fun consent() = question

	override suspend fun start() {
		if (question != null) throw BackendException(Problem.CONSENT)
		asked += "start"
		status.value = status.value.copy(run = Run.ON)
	}

	override suspend fun stop() {
		asked += "stop"
		status.value = status.value.copy(run = Run.OFF)
	}

	/** Apps provided by the other mode. */
	var learned = emptyList<Installed>()

	override suspend fun learn(apps: List<Installed>) {
		learned = apps
	}

	override suspend fun packages() = learned

	override suspend fun rules() = Rules(1, Plan(routes, 1, false, 0, bypass) { null }.lines)

	/** Does not end, like in the engine. */
	override fun flows(): Flow<String> = flow {
		emitAll(lines.asFlow())
		awaitCancellation()
	}

	override suspend fun clearFlows() {
		lines = listOf(FakeModule.HELLO, FakeModule.NOW)
	}
}
