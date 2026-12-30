// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.data

import android.content.Context
import android.content.Intent
import android.os.Process
import androidx.compose.runtime.derivedStateOf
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
 * State of the app, shared by the activity and the tile. Data provided by the backend is only kept while it is
 * displayed. Only used on the main thread.
 */
class Store(
	private val context: Context,
	private val backends: Map<Mode, Backend>,
	private val scope: CoroutineScope,
	private val catalog: Catalog,
	/** Validates the address of a [Resolver]. */
	val kind: (String) -> Kind,
) {
	private val prefs = context.getSharedPreferences("app", Context.MODE_PRIVATE)
	private val writing = Mutex()
	private val watching = Mutex()

	/** Whether it is an IP address that can be used as a resolver. */
	fun plain(address: String) = "://" !in address && kind(address) == Kind.ADDRESS

	/** Null until the user has selected a mode. The first versions only supported [Mode.BPF]. */
	var mode by mutableStateOf(Mode.entries.find { it.name == prefs.getString(MODE, null) } ?: Mode.BPF.takeIf { prefs.getBoolean(BPF, false) })
		private set
	val chosen get() = mode != null
	private val backend get() = backends.getValue(mode!!)

	/** True while the mode is being changed. */
	private var changing by mutableStateOf(false)
	/** True while the module is being installed or updated. */
	var installing by mutableStateOf(false)
		private set
	var tile by mutableStateOf(prefs.getBoolean(TILE, false))
		private set
	/** Sort order of the apps, as last selected by the user. */
	var order by mutableStateOf(Order(Sort.entries.find { it.name == prefs.getString(SORT, null) } ?: Sort.ROUTE, prefs.getBoolean(REVERSED, false)))
		private set
	/** True until routing is turned on for the first time. */
	private var fresh by mutableStateOf(!prefs.getBoolean(USED, chosen))

	/** Groups of apps that the user has collapsed. */
	var folded by mutableStateOf(prefs.getStringSet(FOLDED, null).orEmpty().toSet())
		private set

	/** True until routes that were set by an old version of this app have been removed. */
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
	/** Includes those of apps that were uninstalled since. */
	private var recorded by mutableStateOf<List<Connection>?>(null)
	val connections by derivedStateOf { recorded?.filterNot { removed(it.uid) || it.forUid?.let(::removed) == true } }
	var rules by mutableStateOf<Rules?>(null)
		private set

	/** The last request of the user, until it is complete. */
	private var asked by mutableStateOf<Boolean?>(null)
	private var switching: Job? = null
	private var taps = 0

	/** Incremented to load everything from the backend again. */
	var round by mutableIntStateOf(0)
		private set

	/** Whether [configured] has been loaded: null then means that there is no server. */
	private var known by mutableStateOf(false)

	/** True until the first response of the backend. */
	private var asks by mutableStateOf(chosen)

	/** Whether the data of the first page has been loaded. */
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

	/** See [Status]. */
	val guarded get() = status?.guarded == true

	/** Whether some connections are not recorded. */
	val hidesDirect get() = status?.open == true && (routes.default == Route.DIRECT || Route.DIRECT in routes.apps.values)

	/** Whether the local network is excluded from the VPN, which also applies to rejected apps. */
	val lan get() = status?.open == true && options.switches[Setting.LAN] == true

	/** Whether [Route.OFFLINE] can be selected. */
	val offline get() = status?.offline != false

	/** Apps whose connections through the proxy fail. */
	val troubles get() = status?.troubles.orEmpty()

	/** Follows the state of the backend until cancelled, or until it fails. */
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

	/** Loads everything once. */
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
	 * Uses the configuration of the first mode, or copies the server and the routes to a new one. When switching, the
	 * new mode is started before the old one is stopped. Returns null on success.
	 *
	 * An always-on VPN can only be stopped by the user. [visit] opens the system settings for this and returns when the
	 * user is back.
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
				if (old != null) handOver(old, next, carry(old, next), visit) else if (has != null) {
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

	/** Called after a reboot or an update of the app. The module is updated with the app. */
	suspend fun maintain() {
		if (chosen) attempt { show(prepare(backend)) }
	}

	/** Installs the module again on request of the user. Returns null on success, like the next two functions. */
	suspend fun install() = attempt { prepare(backend, install = true) }.also { if (it == null) retry() }

	/** Enables the module again. */
	suspend fun restore() = attempt { backend.restore() }.also { if (it == null) retry() }

	suspend fun restart() = attempt { backend.restart() }

	/** Copies the settings to [next]. Returns the routes, or null if they are unknown. */
	private suspend fun carry(old: Backend, next: Backend): Routes? {
		val server = server()
		if (server.complete) next.setServer(server)
		// Root access may have been lost when switching away from the module. In this case, the known data is used.
		val all = try {
			old.packages()
		} catch (_: BackendException) {
			null
		}
		all?.let { next.learn(it) }
		val routes = if (known) routes else kept
		routes?.let { next.setRoutes(it) }
		options.remoteDns?.let { if (it != next.options().remoteDns) next.setRemoteDns(it) }
		options.switches[Setting.LAN]?.let { if (it != next.options().switches[Setting.LAN]) next.set(Setting.LAN, it) }
		return routes
	}

	/** Starts [next] if [old] is running, then stops [old]. If either fails, [old] remains in use. */
	private suspend fun handOver(old: Backend, next: Backend, routes: Routes?, visit: suspend () -> Unit) {
		val runs = running
		if (!runs && !guarded) {
			// It may still be set to start after a reboot, or after it was terminated.
			attempt { old.stop() }
			return
		}
		val beside = routes?.let(old::meanwhile)
		try {
			if (runs) {
				prefs.edit { putString(NEXT, backends.entries.first { it.value == next }.key.name) }
				if (beside != routes) next.setRoutes(beside!!)
				next.start()
			}
			if (guarded) leave(old, visit)
			if (runs && beside != routes) next.setRoutes(routes!!)
			old.stop()
		} catch (e: Throwable) {
			// It may still be starting, and both must not run at the same time.
			withContext(NonCancellable) { halt(next) }
			throw e
		}
	}

	/** The last known routes, in case the module is not available. */
	private val kept get() = prefs.getString(ROUTES, null)?.let(Routes::read)

	private fun keep(routes: Routes) = prefs.edit { putString(ROUTES, routes.text()) }

	/** Also called if the app was terminated during the change. */
	private suspend fun halt(next: Backend) {
		next.stop()
		prefs.edit { remove(NEXT) }
	}

	/** Waits until the user has turned off always-on VPN. The system then stops it. */
	private suspend fun leave(old: Backend, visit: suspend () -> Unit) {
		coroutineScope {
			val ended = launch { old.states(status).first { it?.guarded == false } }
			val back = launch { visit() }
			select {
				ended.onJoin {}
				back.onJoin {}
			}
			coroutineContext.cancelChildren()
		}
		if (old.state().guarded) throw BackendException(Problem.ALWAYS_ON)
	}

	/** A system dialog that must be confirmed before [switch] can turn it on, or before changing to [to]. */
	fun consent(to: Mode? = mode): Intent? = to?.let(backends::getValue)?.consent()

	private fun show(new: Status) {
		status = new
		if (!fresh || new.run == Run.OFF || new.run == Run.DOWN) return
		fresh = false
		if (!preset) prefs.edit { putBoolean(USED, true) }
	}

	/** Up to 0.1.0-173, this app set direct routes for calls and Wi-Fi sign-in by default. */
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
			// The switch was used again in the meantime.
			if (tap != taps) return@launch
			problem = failure ?: now
			asked = null
		}
	}

	/** Returns null on success. The new routes are displayed immediately, and reverted on failure. */
	suspend fun setRoutes(new: Routes): Problem? = writing.withLock {
		val old = routes
		routes = new
		attempt { backend.setRoutes(new) }.also { if (it != null) routes = old else keep(new) }
	}

	/** Same as [setRoutes]. */
	suspend fun set(setting: Setting, on: Boolean): Problem? = writing.withLock {
		val old = options
		options = old.copy(switches = old.switches + (setting to on))
		attempt { backend.set(setting, on) }.also { if (it != null) options = old }
	}

	/** Same as [setRoutes]. */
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
	private val uids by derivedStateOf { installed?.mapTo(HashSet()) { it.uid } }

	/** Whether [apps] is complete. */
	val seesAll get() = backend.seesAll

	/** The permission for the list of apps was denied, and there is no module to provide it. */
	var blind by mutableStateOf(false)
		private set

	/** Loads the installed apps again if they or the language have changed. */
	suspend fun loadApps() {
		blind = chosen && !seesAll && AppList.denied(context)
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

	/** Whether no known app of this user has this UID. */
	fun missing(uid: Int) = uid % PER_USER >= FIRST_APP && uid / PER_USER == Process.myUid() / PER_USER && uids?.contains(uid) == false

	/**
	 * Whether the app with this UID was uninstalled. The system does not use the UID for another app until the next reboot,
	 * and connections are not kept that long.
	 */
	fun removed(uid: Int) = missing(uid) && (seesAll || status?.removed?.contains(uid) == true)

	private suspend fun load(): List<App> {
		val all = installed.orEmpty()
		return withContext(Dispatchers.Default) { catalog.load(all) }
			.filter { !chosen || seesAll || !it.clone }.also { apps = it }
	}

	fun app(uid: Int): App? = apps?.let { all ->
		all.find { it.uid == uid } ?: all.find { it.appId == uid % PER_USER }
	}

	suspend fun loadRules(): Problem? = attempt { rules = backend.rules() }

	/** Follows the connections while they are displayed. Waits for the end of the previous call, which clears them. */
	suspend fun watch() = watching.withLock { readConnections() }

	private suspend fun readConnections() = coroutineScope {
		val flows = Flows()
		val asked = HashSet<Int>()
		val lines = backend.flows().produceIn(this)
		try {
			for (line in lines) {
				// Assigned by the main thread, as the list must not change while the page is measured.
				val all = withContext(Dispatchers.Default) {
					flows.add(line)
					while (true) flows.add(lines.tryReceive().getOrNull() ?: break)
					if (flows.ready) flows.all() else null
				} ?: continue
				recorded = all
				// These apps may have been installed since the list was loaded.
				if (asked.addAll(all.map { it.uid }.filter(::missing))) loadApps()
				delay(BATCH)
			}
		} finally {
			lines.cancel()
			recorded = null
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
		/** The mode that was started, but is not in use yet. */
		const val NEXT = "next"
		const val BPF = "bpf"
		const val ROUTES = "routes"
		const val TILE = "tile"
		const val USED = "used"
		const val SORT = "sort"
		const val FOLDED = "folded"
		const val REVERSED = "reversed"
		/** Delay before connecting to the module again after it was updated or restarted. */
		const val RESTART = 1_000L
		const val BATCH = 500L
	}
}
