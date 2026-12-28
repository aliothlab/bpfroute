// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.edit
import io.github.aliothlab.approuting.core.App
import io.github.aliothlab.approuting.core.Configured
import io.github.aliothlab.approuting.core.Connection
import io.github.aliothlab.approuting.core.FIRST_APP
import io.github.aliothlab.approuting.core.Flows
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.core.ModuleException
import io.github.aliothlab.approuting.core.Order
import io.github.aliothlab.approuting.core.PER_USER
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Routes
import io.github.aliothlab.approuting.core.Rules
import io.github.aliothlab.approuting.core.Run
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.core.Sort
import io.github.aliothlab.approuting.core.Status
import io.github.aliothlab.approuting.core.Step
import io.github.aliothlab.approuting.core.home
import java.io.File
import java.util.Locale
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.produceIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * What the app knows, shared by the activity and the tile. The module holds the truth: nothing it
 * can answer is kept here longer than the screen that shows it. Used on the main thread only.
 */
class Store(
	context: Context,
	private val module: Module,
	private val scope: CoroutineScope,
	private val catalog: Catalog,
) {
	private val prefs = context.getSharedPreferences("app", Context.MODE_PRIVATE)
	private val keyFile = File(context.noBackupFilesDir, "server.key")
	private val writing = Mutex()

	var chosen by mutableStateOf(prefs.getBoolean(CHOSEN, false))
		private set
	var tile by mutableStateOf(prefs.getBoolean(TILE, false))
		private set
	/** How the user last sorted the apps. */
	var order by mutableStateOf(Order(Sort.entries.find { it.name == prefs.getString(SORT, null) } ?: Sort.ROUTE, prefs.getBoolean(REVERSED, false)))
		private set
	/** Until routing is turned on for the first time. */
	private var fresh by mutableStateOf(!prefs.getBoolean(USED, chosen))

	/** Until the routes that this app once set by itself are gone. */
	private var preset = chosen && !prefs.contains(USED)
	var status by mutableStateOf<Status?>(null)
		private set
	var problem by mutableStateOf<Problem?>(null)
		private set
	var configured by mutableStateOf<Configured?>(null)
		private set
	var routes by mutableStateOf(Routes())
		private set
	var apps by mutableStateOf<List<App>?>(null)
		private set
	var connections by mutableStateOf<List<Connection>?>(null)
		private set
	var rules by mutableStateOf<Rules?>(null)
		private set

	/** What the user asked for last, until the module has done it. */
	private var asked by mutableStateOf<Boolean?>(null)
	private var switching: Job? = null
	private var taps = 0

	/** Goes up whenever the module should be asked again from the beginning. */
	var round by mutableIntStateOf(0)
		private set

	/** False until the module has answered for the first time. */
	private var asks by mutableStateOf(chosen)

	/** False until what the first page shows is known. */
	val ready get() = !asks && (apps != null || !chosen)

	val step
		get() = when {
			!chosen -> Step.MODE
			configured == null || status?.key == false -> Step.SERVER
			else -> null
		}
	val running get() = asked ?: (problem == null && status?.run !in setOf(null, Run.OFF, Run.DOWN))
	val home get() = home(step, status, problem, asked, routes, fresh)

	/** The apps that cannot get online through the proxy. */
	val troubles get() = status?.troubles.orEmpty()

	/** Follows the module until cancelled, or until it cannot be asked any more. */
	suspend fun follow() {
		while (chosen && sync()) {
			module.states(status).collect { new ->
				if (new == null) return@collect
				show(new)
				if (new.run != Run.OFF) problem = null
			}
			delay(RESTART)
		}
	}

	/** Asks for everything once. */
	suspend fun sync(): Boolean {
		problem = attempt {
			show(module.state())
			configured = module.server()
			routes = module.routes()
			if (preset) unset()
		}
		asks = false
		return problem == null
	}

	/** Asks for root access, and takes over the server the module already has. Null on success. */
	suspend fun choose(): Problem? = attempt {
		val now = module.state()
		if (module.server() != null) {
			module.adopt()
			fresh = false
		}
		show(now)
		configured = module.server()
		routes = module.routes()
	}.also {
		if (it == null) {
			problem = null
			chosen = true
			prefs.edit { putBoolean(CHOSEN, true).putBoolean(USED, !fresh) }
			loadApps()
		}
	}

	private fun show(new: Status) {
		status = new
		if (!fresh || new.run == Run.OFF || new.run == Run.DOWN) return
		fresh = false
		if (!preset) prefs.edit { putBoolean(USED, true) }
	}

	/** Until 0.1.0-173 this app connected what calls and Wi-Fi sign-in need directly by itself. */
	private suspend fun unset() {
		val all = apps ?: load()
		val new = routes.with(all.filter { it.role != null && routes.own(it) == Route.DIRECT }, null)
		if (new != routes) module.setRoutes(new)
		routes = new
		preset = false
		prefs.edit { putBoolean(USED, !fresh) }
	}

	fun switch(on: Boolean) {
		val before = switching
		val tap = ++taps
		asked = on
		problem = null
		switching = scope.launch {
			if (on) before?.join()
			val failure = attempt { if (on) module.start() else module.stop() }
			val now = attempt { show(module.state()) }
			// A later tap has taken over.
			if (tap != taps) return@launch
			problem = failure ?: now
			asked = null
		}
	}

	/** Null on success. The new routes show at once, and are taken back when the module refuses. */
	suspend fun setRoutes(new: Routes): Problem? = writing.withLock {
		val old = routes
		routes = new
		attempt { module.setRoutes(new) }.also { if (it != null) routes = old }
	}

	suspend fun setServer(server: Server): Problem? = attempt {
		module.setServer(server.trimmed())
		configured = module.server()
		show(module.state())
	}

	suspend fun test(server: Server): Result<Int> = try {
		Result.success(module.test(server))
	} catch (e: ModuleException) {
		Result.failure(e)
	}

	suspend fun server(): Server = withContext(Dispatchers.IO) {
		val key = if (keyFile.canRead()) keyFile.readText().trim() else ""
		configured?.let { Server(it.host, "${it.port}", key) } ?: Server()
	}

	private var locale: Locale? = null
	private var installed by mutableStateOf<List<Installed>?>(null)

	/** Reads the installed apps again when they, or the language of their names, have changed. */
	suspend fun loadApps() {
		val now = Locale.getDefault()
		if (withContext(Dispatchers.IO) { catalog.changed() } || apps == null || locale != now) {
			locale = now
			load()
		}
		if (!chosen) return
		val all = try {
			module.packages()
		} catch (_: ModuleException) {
			return
		}
		if (all == installed) return
		installed = all
		load()
	}

	/** A uid of this user that the system no longer has. */
	fun removed(uid: Int) = uid in FIRST_APP..<PER_USER && installed?.none { it.uid == uid } == true

	private suspend fun load(): List<App> {
		val all = installed.orEmpty()
		return withContext(Dispatchers.Default) { catalog.load(all) }.also { apps = it }
	}

	fun app(uid: Int): App? = apps?.let { all ->
		all.find { it.uid == uid } ?: all.find { it.appId == uid % PER_USER }
	}

	suspend fun loadRules(): Problem? = attempt { rules = module.rules() }

	/** Follows the connections while a page shows them. */
	suspend fun watch() = coroutineScope {
		val flows = Flows()
		val lines = module.flows().produceIn(this)
		try {
			withContext(Dispatchers.Default) {
				for (line in lines) {
					flows.add(line)
					while (true) flows.add(lines.tryReceive().getOrNull() ?: break)
					if (!flows.ready) continue
					connections = flows.all()
					delay(BATCH)
				}
			}
		} finally {
			lines.cancel()
			connections = null
		}
	}

	suspend fun clearConnections(): Problem? = attempt { module.clearFlows() }.also { if (it == null) retry() }

	fun retry() {
		round++
	}

	fun sort(new: Order) {
		order = new
		prefs.edit { putString(SORT, new.by.name).putBoolean(REVERSED, new.reversed) }
	}

	fun tileAdded(added: Boolean) {
		tile = added
		prefs.edit { putBoolean(TILE, added) }
	}

	private suspend fun attempt(block: suspend () -> Unit): Problem? = try {
		block()
		null
	} catch (e: ModuleException) {
		e.problem
	}

	private companion object {
		const val CHOSEN = "bpf"
		const val TILE = "tile"
		const val USED = "used"
		const val SORT = "sort"
		const val REVERSED = "reversed"
		/** The module was updated or restarted. */
		const val RESTART = 1_000L
		const val BATCH = 500L
	}
}
