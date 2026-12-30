// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.data

import android.content.Context
import android.content.Intent
import android.os.Process
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.edit
import io.github.aliothlab.approuting.core.App
import io.github.aliothlab.approuting.core.Backend
import io.github.aliothlab.approuting.core.BackendException
import io.github.aliothlab.approuting.core.Configured
import io.github.aliothlab.approuting.core.Connection
import io.github.aliothlab.approuting.core.FIRST_APP
import io.github.aliothlab.approuting.core.Flows
import io.github.aliothlab.approuting.core.Guard
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Kept
import io.github.aliothlab.approuting.core.Kind
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.Options
import io.github.aliothlab.approuting.core.Order
import io.github.aliothlab.approuting.core.PER_USER
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.Resolver
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Routes
import io.github.aliothlab.approuting.core.Rules
import io.github.aliothlab.approuting.core.Run
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.core.Setting
import io.github.aliothlab.approuting.core.Sort
import io.github.aliothlab.approuting.core.Status
import io.github.aliothlab.approuting.core.Step
import io.github.aliothlab.approuting.core.home
import java.util.Locale
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.produceIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * What the app knows, shared by the activity and the tile. The backend holds the truth: nothing it
 * can answer is kept here longer than the screen that shows it. Used on the main thread only.
 */
class Store(
	private val context: Context,
	private val backends: Map<Mode, Backend>,
	private val scope: CoroutineScope,
	private val catalog: Catalog,
	/** How the address of a [Resolver] is written. */
	val kind: (String) -> Kind,
) {
	private val prefs = context.getSharedPreferences("app", Context.MODE_PRIVATE)
	private val writing = Mutex()
	private val watching = Mutex()

	/** Whether it is an IP address, and one that can be asked. */
	fun plain(address: String) = "://" !in address && kind(address) == Kind.ADDRESS

	/** Null until the user has chosen one. The first versions had only [Mode.BPF]. */
	var mode by mutableStateOf(Mode.entries.find { it.name == prefs.getString(MODE, null) } ?: Mode.BPF.takeIf { prefs.getBoolean(BPF, false) })
		private set
	val chosen get() = mode != null
	private val backend get() = backends.getValue(mode!!)

	/** While it changes. */
	private var changing by mutableStateOf(false)
	/** While the module is installed or updated. */
	var installing by mutableStateOf(false)
		private set
	var tile by mutableStateOf(prefs.getBoolean(TILE, false))
		private set
	/** How the user last sorted the apps. */
	var order by mutableStateOf(Order(Sort.entries.find { it.name == prefs.getString(SORT, null) } ?: Sort.ROUTE, prefs.getBoolean(REVERSED, false)))
		private set
	/** Until routing is turned on for the first time. */
	private var fresh by mutableStateOf(!prefs.getBoolean(USED, chosen))

	/** The groups of apps that the user has folded away. */
	var folded by mutableStateOf(prefs.getStringSet(FOLDED, null).orEmpty().toSet())
		private set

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
	var options by mutableStateOf(Options())
		private set
	var apps by mutableStateOf<List<App>?>(null)
		private set
	var connections by mutableStateOf<List<Connection>?>(null)
		private set
	var rules by mutableStateOf<Rules?>(null)
		private set

	/** What the user asked for last, until it is done. */
	private var asked by mutableStateOf<Boolean?>(null)
	private var switching: Job? = null
	private var taps = 0

	/** Goes up whenever the backend should be asked again from the beginning. */
	var round by mutableIntStateOf(0)
		private set

	/** Whether [configured] has been asked for: null means that there is none. */
	private var known by mutableStateOf(false)

	/** False until the backend has answered for the first time. */
	private var asks by mutableStateOf(chosen)

	/** False until what the first page shows is known. */
	val ready get() = !asks && (apps != null || !chosen)

	val step
		get() = when {
			!chosen -> Step.MODE
			!known -> Step.LOADING
			configured == null || status?.key == false -> Step.SERVER
			else -> null
		}
	val running get() = asked ?: (problem == null && status?.run !in setOf(null, Run.OFF, Run.DOWN, Run.REVOKED))
	private var privateDns by mutableStateOf(false)
	val home get() = home(step, status, problem, asked, routes, fresh, changing, installing, configured?.dns, privateDns)

	/** Whether the system keeps the VPN on, so that this app cannot end it. */
	val guarded get() = mode == Mode.VPN && status?.guard.let { it != null && it != Guard.NONE }

	/** Apps that connect directly are outside of a VPN, unless the system blocks all that is. */
	val hidesDirect get() = mode == Mode.VPN && status?.guard != Guard.BLOCKING && (routes.default == Route.DIRECT || Route.DIRECT in routes.apps.values)

	/** Whether even apps that are rejected reach the local network, which a VPN leaves outside. */
	val lan get() = mode == Mode.VPN && status?.guard != Guard.BLOCKING && options.switches[Setting.LAN] == true

	/** The apps that cannot get online through the proxy. */
	val troubles get() = status?.troubles.orEmpty()

	/** Follows the backend until cancelled, or until it cannot be asked any more. */
	suspend fun follow() = coroutineScope {
		val network = launch { NetworkDns.watch(context).collect { privateDns = it?.name != null } }
		while (chosen && sync()) {
			backend.states(status).collect { new ->
				if (new == null) return@collect
				show(new)
				if (new.run != Run.OFF) problem = null
			}
			delay(RESTART)
		}
		network.cancel()
	}

	/** Asks for everything once. */
	suspend fun sync(): Boolean {
		problem = attempt {
			if (!changing) prefs.getString(NEXT, null)?.let { halt(backends.getValue(Mode.valueOf(it))) }
			show(prepare(backend))
			routes = backend.routes().also(::keep)
			options = backend.options()
			configured = backend.server()
			known = true
			if (preset) unset()
		}
		asks = false
		return problem == null
	}

	/**
	 * Takes over what the first mode already has, or else brings the server and the routes along. What
	 * runs goes on: the new mode starts before the old one stops. Null on success.
	 *
	 * Only the user can end a VPN that is always on. [visit] shows the system's settings for that, and
	 * returns when the user is back.
	 */
	suspend fun choose(new: Mode, visit: suspend () -> Unit = {}): Problem? {
		val old = mode?.takeIf { it != new }?.let(backends::getValue)
		val next = backends.getValue(new)
		changing = old != null
		val failure = try {
			attempt {
				val now = prepare(next, install = true)
				if (old != null && now.kept == Kept.RESTART) throw BackendException(Problem.RESTART)
				val has = next.server()
				if (old != null) bring(old, next, visit) else if (has != null) {
					next.adopt()
					fresh = false
				}
				show(if (old == null) now else next.state())
				routes = next.routes().also(::keep)
				options = next.options()
				configured = next.server()
				known = true
			}
		} finally {
			changing = false
		}
		if (failure != null) return failure
		problem = null
		mode = new
		prefs.edit { putString(MODE, new.name).remove(NEXT).putBoolean(USED, !fresh) }
		loadApps()
		return null
	}

	private suspend fun prepare(backend: Backend, install: Boolean = false) = try {
		backend.prepare(install) { installing = true }
	} finally {
		installing = false
	}

	/** After the phone has restarted, or the app was updated: the module goes with the app. */
	suspend fun maintain() {
		if (chosen) attempt { show(prepare(backend)) }
	}

	/** Installs the module again because the user has asked for it. As [setServer], like the next two. */
	suspend fun install() = attempt { prepare(backend, install = true) }.also { if (it == null) retry() }

	/** The user wants the module after all. */
	suspend fun restore() = attempt { backend.restore() }.also { if (it == null) retry() }

	suspend fun restart() = attempt { backend.restart() }

	private suspend fun bring(old: Backend, next: Backend, visit: suspend () -> Unit) {
		val server = server()
		if (server.complete) next.setServer(server)
		// Whoever leaves the module behind may no longer have root. What is known already stays then.
		val all = try {
			old.packages()
		} catch (_: BackendException) {
			null
		}
		all?.let { next.learn(it) }
		val wanted = if (known) routes else kept
		// Until the user has been to the settings, what the VPN connects directly leaves as from this app.
		val both = if (running && guarded) wanted?.let { it.copy(apps = it.apps + ("${context.packageName}@${Process.myUid() / PER_USER}" to Route.DIRECT)) } else null
		(both ?: wanted)?.let { next.setRoutes(it) }
		options.remoteDns?.let { if (it != next.options().remoteDns) next.setRemoteDns(it) }
		options.switches[Setting.LAN]?.let { if (it != next.options().switches[Setting.LAN]) next.set(Setting.LAN, it) }
		val runs = running
		if (!runs && !guarded) return
		try {
			if (runs) {
				prefs.edit { putString(NEXT, backends.entries.first { it.value == next }.key.name) }
				next.start()
			}
			if (guarded) leave(old, visit)
			if (both != null) next.setRoutes(wanted!!)
			old.stop()
		} catch (e: Throwable) {
			// It may still come up later, and never are there two.
			withContext(NonCancellable) { halt(next) }
			throw e
		}
	}

	/** The routes as they were last read, for when the module cannot be asked any more. */
	private val kept get() = prefs.getString(ROUTES, null)?.let(Routes::read)

	private fun keep(routes: Routes) = prefs.edit { putString(ROUTES, routes.text()) }

	/** Also when this app ended before it could finish the change. */
	private suspend fun halt(next: Backend) {
		next.stop()
		prefs.edit { remove(NEXT) }
	}

	/** Until the user no longer has the VPN always on. The system then ends it by itself. */
	private suspend fun leave(old: Backend, visit: suspend () -> Unit) {
		coroutineScope {
			val ended = launch { old.states(status).first { it?.guard == Guard.NONE } }
			val back = launch { visit() }
			select {
				ended.onJoin {}
				back.onJoin {}
			}
			coroutineContext.cancelChildren()
		}
		if (old.state().guard != Guard.NONE) throw BackendException(Problem.ALWAYS_ON)
	}

	/** What the user has to answer before [switch] can turn it on, or before the change to [to]. */
	fun consent(to: Mode? = mode): Intent? = to?.let(backends::getValue)?.consent()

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
		if (new != routes) backend.setRoutes(new)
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
			val failure = attempt { if (on) backend.start() else backend.stop() }
			val now = attempt { show(backend.state()) }
			// A later tap has taken over.
			if (tap != taps) return@launch
			problem = failure ?: now
			asked = null
		}
	}

	/** Null on success. The new routes show at once, and are taken back when the backend refuses. */
	suspend fun setRoutes(new: Routes): Problem? = writing.withLock {
		val old = routes
		routes = new
		attempt { backend.setRoutes(new) }.also { if (it != null) routes = old else keep(new) }
	}

	/** As [setRoutes]. */
	suspend fun set(setting: Setting, on: Boolean): Problem? = writing.withLock {
		val old = options
		options = old.copy(switches = old.switches + (setting to on))
		attempt { backend.set(setting, on) }.also { if (it != null) options = old }
	}

	/** As [setRoutes]. */
	suspend fun setRemoteDns(address: String): Problem? = writing.withLock {
		val old = options
		options = old.copy(remoteDns = address)
		attempt { backend.setRemoteDns(address) }.also { if (it != null) options = old }
	}

	suspend fun setServer(server: Server): Problem? = attempt {
		backend.setServer(server.trimmed())
		configured = backend.server()
		show(backend.state())
	}

	suspend fun test(server: Server): Result<Int> = try {
		Result.success(backend.test(server.trimmed()))
	} catch (e: BackendException) {
		Result.failure(e)
	}

	suspend fun server(): Server = configured?.let { Server(it.host, "${it.port}", backend.key(), it.dns) } ?: Server()

	private var locale: Locale? = null
	private var installed by mutableStateOf<List<Installed>?>(null)

	/** The user does not let this app see the others, and there is no module to ask. */
	var blind by mutableStateOf(false)
		private set

	/** Reads the installed apps again when they, or the language of their names, have changed. */
	suspend fun loadApps() {
		blind = mode == Mode.VPN && AppList.denied(context)
		val now = Locale.getDefault()
		if (withContext(Dispatchers.IO) { catalog.changed() } || apps == null || locale != now) {
			locale = now
			load()
		}
		if (!chosen) return
		val all = try {
			backend.packages()
		} catch (_: BackendException) {
			return
		}
		if (all == installed) return
		installed = all
		load()
	}

	/** A uid of this user that no app is known to have. */
	fun missing(uid: Int) = uid in FIRST_APP..<PER_USER && installed?.none { it.uid == uid } == true

	private suspend fun load(): List<App> {
		val all = installed.orEmpty()
		return withContext(Dispatchers.Default) { catalog.load(all) }
			// a VPN is only for the user that started it
			.filter { mode != Mode.VPN || !it.clone }.also { apps = it }
	}

	fun app(uid: Int): App? = apps?.let { all ->
		all.find { it.uid == uid } ?: all.find { it.appId == uid % PER_USER }
	}

	suspend fun loadRules(): Problem? = attempt { rules = backend.rules() }

	/** Follows the connections while they are displayed. Waits for the end of the previous call, which clears them. */
	suspend fun watch() = watching.withLock { readConnections() }

	private suspend fun readConnections() = coroutineScope {
		val flows = Flows()
		val lines = backend.flows().produceIn(this)
		try {
			for (line in lines) {
				// Assigned by the main thread, as the list must not change while the page is measured.
				connections = withContext(Dispatchers.Default) {
					flows.add(line)
					while (true) flows.add(lines.tryReceive().getOrNull() ?: break)
					if (flows.ready) flows.all() else null
				} ?: continue
				delay(BATCH)
			}
		} finally {
			lines.cancel()
			connections = null
		}
	}

	suspend fun clearConnections(): Problem? = attempt { backend.clearFlows() }.also { if (it == null) retry() }

	fun retry() {
		round++
	}

	fun fold(group: String) {
		folded = if (group in folded) folded - group else folded + group
		prefs.edit { putStringSet(FOLDED, folded) }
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
	} catch (e: BackendException) {
		e.problem
	}

	private companion object {
		const val MODE = "mode"
		/** The mode that was started and is not used yet. */
		const val NEXT = "next"
		const val BPF = "bpf"
		const val ROUTES = "routes"
		const val TILE = "tile"
		const val USED = "used"
		const val SORT = "sort"
		const val FOLDED = "folded"
		const val REVERSED = "reversed"
		/** The module was updated or restarted. */
		const val RESTART = 1_000L
		const val BATCH = 500L
	}
}
