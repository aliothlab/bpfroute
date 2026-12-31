// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.provider.Settings
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import androidx.core.content.edit
import io.github.aliothlab.approuting.core.Backend
import io.github.aliothlab.approuting.core.BackendException
import io.github.aliothlab.approuting.core.Configured
import io.github.aliothlab.approuting.core.Denial
import io.github.aliothlab.approuting.core.Guard
import io.github.aliothlab.approuting.core.Health
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Options
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.REMOTE_DNS
import io.github.aliothlab.approuting.core.Reason
import io.github.aliothlab.approuting.core.Resolver
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Routes
import io.github.aliothlab.approuting.core.Rules
import io.github.aliothlab.approuting.core.Run
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.core.Status
import io.github.aliothlab.approuting.core.failure
import io.github.aliothlab.approuting.core.int
import io.github.aliothlab.approuting.core.key
import io.github.aliothlab.approuting.core.parse
import io.github.aliothlab.approuting.core.text
import io.github.aliothlab.approuting.core.troubles
import io.github.aliothlab.approuting.core.word
import io.github.aliothlab.approuting.data.NetworkDns
import java.io.FileInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.channels.trySendBlocking
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * This app as a VPN. Runs independently of the activity, and stores the settings that are stored by the module in the
 * other mode. Only used on the main thread.
 */
class Vpn(private val context: Context, native: Lazy<Engine>, private val vault: Vault, private val scope: CoroutineScope) : Backend {
	override val seesAll = false
	override val opensLan = false

	private val prefs = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)
	private val connectivity = context.getSystemService(ConnectivityManager::class.java)
	private val known = Known(context.packageManager, prefs, Plan.user(Process.myUid()))
	private val now = MutableStateFlow(Status(null, Run.OFF, denial = Denial.REJECTED, guard = Guard.NONE))
	private val applying = Mutex()

	/** The last request of the user. */
	private var wanted
		get() = prefs.getBoolean(ON, false)
		set(value) = prefs.edit { putBoolean(ON, value) }

	private val engine by lazy { native.value.also { it.open(host) } }

	/** Set while the VPN is running or starting. */
	private var service: Tunnel? = null
	private var shape: Shape? = null

	private val grapheneOs by lazy { context.packageManager.isGrapheneOs }

	/** Whether the system uses encrypted DNS in the current network. */
	private var encrypted = false

	/**
	 * How the system treats apps that are excluded from the VPN while it blocks connections without VPN. On AOSP, their
	 * DNS queries are still sent, see `getNetworkForDnsLocked()` in `NetworkController.cpp`. Once this is fixed, all
	 * systems can be treated like GrapheneOS, see develop.md. Even there, the queries of [privileged] apps are sent, and
	 * those of all apps with DNS over HTTPS, as they share a connection of the system, see `res_doh_send()` in
	 * `res_send.cpp`.
	 */
	private fun denial(guard: Guard) = if (guard == Guard.BLOCKING && grapheneOs && !encrypted) Denial.BLOCKED else Denial.REJECTED

	private val host = object : Engine.Host {
		override fun owner(tcp: Boolean, from: ByteArray, fromPort: Int, to: ByteArray, toPort: Int) = connectivity.getConnectionOwnerUid(
			if (tcp) OsConstants.IPPROTO_TCP else OsConstants.IPPROTO_UDP,
			InetSocketAddress(InetAddress.getByAddress(from), fromPort), InetSocketAddress(InetAddress.getByAddress(to), toPort),
		)

		override fun changed() {
			scope.launch { refresh() }
		}
	}

	/** The network used by the VPN. The default network of a VPN app is its own VPN. */
	private val network = object : ConnectivityManager.NetworkCallback() {
		private var last: Network? = null

		override fun onAvailable(network: Network) {
			if (last != null && last != network) engine.moved()
			last = network
			now.update { it.copy(net = true) }
		}

		override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
			val before = encrypted
			tell(network, properties)
			if (encrypted != before) scope.launch { apply() }
		}

		override fun onLost(network: Network) = now.update { it.copy(net = false) }
	}

	private fun tell(network: Network?, properties: LinkProperties?) {
		encrypted = properties?.isPrivateDnsActive == true
		val cellular = connectivity.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
		check(engine.setLinks(properties?.links(cellular).orEmpty().joinToString(" "))) { "links" }
	}

	/** The system stores the settings of the always-on VPN when it has applied them. */
	private val settings = object : ContentObserver(Handler(Looper.getMainLooper())) {
		override fun onChange(selfChange: Boolean) {
			scope.launch { state() }
		}
	}

	/** Newly installed apps may already have a route. */
	private val installs = object : BroadcastReceiver() {
		override fun onReceive(context: Context, intent: Intent) {
			val name = intent.data!!.schemeSpecificPart
			val uid = intent.getIntExtra(Intent.EXTRA_UID, Process.INVALID_UID)
			val added = intent.action == Intent.ACTION_PACKAGE_ADDED
			val update = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false) && !intent.getBooleanExtra(Intent.EXTRA_ARCHIVAL, false)
			if (added || !update) moved(name, uid, added)
		}
	}

	fun moved(name: String, uid: Int, added: Boolean) = scope.launch {
		if (!added) now.update { it.copy(removed = it.removed + uid) }
		if (key(name, uid) in routes().apps) known.moved(name, uid.takeIf { added })
		apply()
	}

	override fun consent(): Intent? = VpnService.prepare(context)

	/** The system only provides this to a running VPN. Before that, its stored setting is sufficient for the start. */
	private val guard: Guard
		get() {
			if (shape != null) return VpnService().run { if (!isAlwaysOn) Guard.NONE else if (isLockdownEnabled) Guard.BLOCKING else Guard.ALWAYS_ON }
			if (Settings.Secure.getInt(context.contentResolver, LOCKDOWN, 0) == 1 && consent() == null) return Guard.BLOCKING
			return now.value.guard.takeIf { it != Guard.BLOCKING } ?: Guard.NONE
		}

	private fun refresh() {
		val state = JSONObject(engine.state())
		val server = word<Health>(state.text("server")).let { if (it == Health.LOCAL && local) Health.UNREACHABLE else it }
		now.update { it.copy(server = server, reason = Reason.of(state.text("reason")), troubles = troubles(state.getJSONArray("troubles"))) }
	}

	/** Whether this app may access the local network. With the permission, [Health.LOCAL] of the engine is a normal connection failure. */
	private val local get() = context.checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED

	// Events of the service.

	/** Ignored if the VPN was stopped before the system created the service. */
	fun open(from: Tunnel) {
		if (now.value.run != Run.STARTING && !wanted && !from.isAlwaysOn) return from.stopSelf()
		service = from
		scope.launch { apply() }
	}

	/** The VPN was stopped by the user or by another VPN. Always-on VPN is off as well. */
	fun revoked() {
		wanted = false
		now.update { it.copy(guard = Guard.NONE) }
		end(Run.REVOKED)
	}

	fun closed(from: Tunnel) {
		if (service == from) end(Run.OFF)
	}

	/** Called after a reboot, or a restart of the app. */
	fun resume() {
		if (service == null && wanted && consent() == null) launch()
	}

	private fun launch() {
		now.update { it.copy(run = Run.STARTING) }
		context.startForegroundService(Intent(context, Tunnel::class.java))
	}

	private fun end(run: Run) {
		val service = service ?: return
		this.service = null
		if (shape != null) {
			shape = null
			engine.stop()
			connectivity.unregisterNetworkCallback(network)
			context.contentResolver.unregisterContentObserver(settings)
			context.unregisterReceiver(installs)
			context.stopService(Intent(context, Keeper::class.java))
		}
		service.stopForeground(VpnService.STOP_FOREGROUND_REMOVE)
		service.stopSelf()
		now.update { Status(null, run, key = it.key, denial = it.denial, privileged = it.privileged, guard = it.guard, removed = it.removed) }
	}

	/** Applies the routes to the engine and the system. Stops the VPN if it is no longer allowed. */
	private suspend fun apply(): Unit = applying.withLock {
		val guard = guard
		if (service != null && shape == null) {
			val active = connectivity.activeNetwork
			tell(active, connectivity.getLinkProperties(active))
			now.update { it.copy(net = active != null) }
		}
		val denial = denial(guard)
		val privileged = if (denial == Denial.BLOCKED) withContext(Dispatchers.Default) { privileged(context) } else emptySet()
		now.update { it.copy(guard = guard, denial = denial, privileged = privileged) }
		val service = service ?: return
		if (shape == null && !ready()) return end(Run.OFF)
		val plan = plan(guard)
		// it may have been stopped in the meantime
		if (this.service != service) return
		check(engine.setPolicy(plan.policy)) { "policy" }
		val new = plan.shape(context.packageName to Process.myUid())
		if (new == shape) return
		// This blocks. The system disconnects the previous VPN before the new one is available.
		val tun = withContext(Dispatchers.IO) { service.establish(new) }
		if (this.service != service) {
			tun?.close()
			return
		}
		if (tun == null) return end(Run.REVOKED)
		check(engine.start(tun.detachFd())) { "interface" }
		if (shape == null) {
			connectivity.registerBestMatchingNetworkCallback(NetworkDns.BELOW, network, Handler(Looper.getMainLooper()))
			for (name in listOf(ALWAYS_ON, LOCKDOWN)) context.contentResolver.registerContentObserver(Settings.Secure.getUriFor(name), false, settings)
			context.registerReceiver(installs, INSTALLS, Context.RECEIVER_NOT_EXPORTED)
			context.startService(Intent(context, Keeper::class.java))
		}
		shape = new
		wanted = true
		now.update { it.copy(run = Run.ON) }
	}

	/**
	 * Passes the server to the engine. Returns false if there is none, or its key could not be read and must be entered
	 * again.
	 */
	private suspend fun ready(): Boolean {
		now.update { it.copy(run = Run.STARTING) }
		val server = server() ?: return false
		check(engine.setRemoteDns(options().remoteDns!!)) { "remote DNS" }
		val known = engine.setServer(server.host, server.port, key(), server.dns?.address, server.dns?.bootstrap)
		now.update { it.copy(key = known) }
		return known
	}

	private suspend fun plan(guard: Guard): Plan {
		val routes = routes()
		val generation = prefs.getLong(GENERATION, 0)
		val status = now.value
		return withContext(Dispatchers.Default) {
			Plan(routes, generation, guard == Guard.BLOCKING, { status.denial(setOf(it)) == Denial.BLOCKED }, Plan.user(Process.myUid()), known::find)
		}
	}

	// Backend interface.

	/** Also checks the system settings, as there is no event for changes while the VPN is off, or of permissions. */
	override suspend fun state(): Status {
		if (now.value.server == Health.LOCAL) {
			refresh()
			// the server may be reachable now
			if (now.value.server != Health.LOCAL) engine.moved()
		}
		if (now.value.guard != guard) apply()
		return now.value
	}

	override fun states(from: Status?): Flow<Status?> = now

	override suspend fun routes() = Routes.read(prefs.getString(ROUTES, null).orEmpty())

	override suspend fun setRoutes(routes: Routes) {
		prefs.edit { putString(ROUTES, routes.text()).putLong(GENERATION, (prefs.getLong(GENERATION, 0) + 1) and MASK) }
		apply()
	}

	/**
	 * The connections of the engine belong to this app. The other mode must not proxy them, as its own connections still
	 * go through the engine.
	 */
	override fun meanwhile(routes: Routes) =
		if (shape == null) routes else routes.copy(apps = routes.apps + (key(context.packageName, Process.myUid()) to Route.DIRECT))

	override suspend fun server() = prefs.getString(HOST, null)?.let { Configured(it, prefs.getInt(PORT, 0), dns = prefs.getString(DNS, null)?.let { dns -> Resolver(dns, prefs.getString(BOOTSTRAP, null)) }) }

	override suspend fun key() = withContext(Dispatchers.IO) { vault.read().orEmpty() }

	override suspend fun setServer(server: Server) {
		withContext(Dispatchers.IO) { vault.write(server.key) }
		prefs.edit { putString(HOST, server.host).putInt(PORT, server.port.toInt()).putString(DNS, server.dns?.address).putString(BOOTSTRAP, server.dns?.bootstrap) }
		now.update { it.copy(key = true) }
		if (service != null) engine.setServer(server.host, server.port.toInt(), server.key, server.dns?.address, server.dns?.bootstrap)
	}

	override suspend fun options() = Options(remoteDns = prefs.getString(REMOTE, null) ?: REMOTE_DNS)

	override suspend fun setRemoteDns(address: String) {
		prefs.edit { putString(REMOTE, address) }
		if (service != null) engine.setRemoteDns(address)
	}

	override suspend fun test(server: Server): Int {
		val line = parse(runInterruptible(Dispatchers.IO) { engine.test(server.host, server.port.toInt(), server.key, server.dns?.address, server.dns?.bootstrap) })
		return line?.int("ms") ?: throw failure(line).let { if (it.problem == Problem.LOCAL && local) BackendException(Problem.UNREACHABLE) else it }
	}

	override suspend fun start() {
		if (now.value.run == Run.ON) return
		if (consent() != null) throw BackendException(Problem.CONSENT)
		launch()
		if (now.first { it.run != Run.STARTING }.run == Run.REVOKED) throw BackendException(Problem.CONSENT)
	}

	override suspend fun stop() {
		wanted = false
		end(Run.OFF)
		now.update { it.copy(run = Run.OFF) }
	}

	override suspend fun learn(apps: List<Installed>) = withContext(Dispatchers.Default) { known.learn(apps) }

	/** The permission for the list of apps may have been granted in the meantime. There is no event for this. */
	override suspend fun packages(): List<Installed> {
		apply()
		return withContext(Dispatchers.Default) { known.all() }
	}

	override suspend fun rules() = Rules(prefs.getLong(GENERATION, 0), plan(guard).lines)

	override fun flows(): Flow<String> = callbackFlow {
		val (mine, other) = ParcelFileDescriptor.createSocketPair()
		engine.follow(other.detachFd())
		Thread {
			FileInputStream(mine.fileDescriptor).bufferedReader().forEachLine { trySendBlocking(it) }
			mine.close()
			close()
		}.start()
		// closing the socket ends reading here and writing in the engine
		awaitClose {
			try {
				Os.shutdown(mine.fileDescriptor, OsConstants.SHUT_RDWR)
			} catch (_: ErrnoException) {
				// already closed by the engine
			}
		}
	}.flowOn(Dispatchers.Main.immediate)

	override suspend fun clearFlows() = engine.clear()

	private companion object {
		/** Of `Settings.Secure`, readable by apps. */
		const val ALWAYS_ON = "always_on_vpn_app"
		const val LOCKDOWN = "always_on_vpn_lockdown"

		const val HOST = "host"
		const val PORT = "port"
		const val DNS = "dns"
		const val BOOTSTRAP = "bootstrap"
		const val REMOTE = "remote dns"
		const val ROUTES = "routes"
		const val ON = "on"
		const val GENERATION = "generation"
		/** The engine uses 32 bits. */
		const val MASK = 0x7fffffffL

		val INSTALLS = IntentFilter().apply {
			addAction(Intent.ACTION_PACKAGE_ADDED)
			addAction(Intent.ACTION_PACKAGE_REMOVED)
			addDataScheme("package")
		}
	}
}
