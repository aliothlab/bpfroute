// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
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
import io.github.aliothlab.approuting.core.Guard
import io.github.aliothlab.approuting.core.Health
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Options
import io.github.aliothlab.approuting.core.Problem
import io.github.aliothlab.approuting.core.REMOTE_DNS
import io.github.aliothlab.approuting.core.Reason
import io.github.aliothlab.approuting.core.Resolver
import io.github.aliothlab.approuting.core.Routes
import io.github.aliothlab.approuting.core.Rules
import io.github.aliothlab.approuting.core.Run
import io.github.aliothlab.approuting.core.Server
import io.github.aliothlab.approuting.core.Setting
import io.github.aliothlab.approuting.core.Status
import io.github.aliothlab.approuting.core.failure
import io.github.aliothlab.approuting.core.int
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
 * This app as a VPN. It goes on without the activity, and holds the settings that the module holds
 * in the other mode. Used on the main thread only.
 */
class Vpn(private val context: Context, native: Lazy<Engine>, private val vault: Vault, private val scope: CoroutineScope) : Backend {
	private val prefs = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)
	private val connectivity = context.getSystemService(ConnectivityManager::class.java)
	private val known = Known(context.packageManager, prefs, Plan.user(Process.myUid()))
	private val now = MutableStateFlow(Status(null, Run.OFF))
	private val applying = Mutex()

	/** What the user asked for last. */
	private var wanted
		get() = prefs.getBoolean(ON, false)
		set(value) = prefs.edit { putBoolean(ON, value) }

	private val engine by lazy { native.value.also { it.open(host) } }

	/** While the VPN runs, or is about to. */
	private var service: Tunnel? = null
	private var shape: Shape? = null

	private val host = object : Engine.Host {
		override fun owner(tcp: Boolean, from: ByteArray, fromPort: Int, to: ByteArray, toPort: Int) = connectivity.getConnectionOwnerUid(
			if (tcp) OsConstants.IPPROTO_TCP else OsConstants.IPPROTO_UDP,
			InetSocketAddress(InetAddress.getByAddress(from), fromPort), InetSocketAddress(InetAddress.getByAddress(to), toPort),
		)

		override fun changed() {
			scope.launch { refresh() }
		}
	}

	/** The network below the VPN. For the owner of a VPN, the default network is that VPN. */
	private val network = object : ConnectivityManager.NetworkCallback() {
		private var last: Network? = null

		override fun onAvailable(network: Network) {
			if (last != null && last != network) engine.moved()
			last = network
			now.update { it.copy(net = true) }
		}

		override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = tell(network, properties)

		override fun onLost(network: Network) = now.update { it.copy(net = false) }
	}

	private fun tell(network: Network?, properties: LinkProperties?) {
		val cellular = connectivity.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
		check(engine.setLinks(properties?.links(cellular).orEmpty().joinToString(" "))) { "links" }
	}

	/** The system does not say when it begins or ceases to block what is outside the VPN, but it then makes the VPN's network anew. */
	private val own = object : ConnectivityManager.NetworkCallback() {
		override fun onAvailable(network: Network) {
			scope.launch { state() }
		}
	}

	/** An app that was not there may have a route already. */
	private val installs = object : BroadcastReceiver() {
		override fun onReceive(context: Context, intent: Intent) {
			val name = intent.data!!.schemeSpecificPart
			val uid = intent.getIntExtra(Intent.EXTRA_UID, Process.INVALID_UID)
			val added = intent.action == Intent.ACTION_PACKAGE_ADDED
			if (added || !intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) moved(name, uid, added)
		}
	}

	fun moved(name: String, uid: Int, added: Boolean) = scope.launch {
		if ("$name@${Plan.user(uid)}" in routes().apps) known.moved(name, uid.takeIf { added })
		apply()
	}

	override fun consent(): Intent? = VpnService.prepare(context)

	/** The system tells it only to a VPN that runs. Before that, what it keeps of its setting says as much as is needed to begin. */
	private val guard: Guard
		get() {
			if (shape != null) return VpnService().run { if (!isAlwaysOn) Guard.NONE else if (isLockdownEnabled) Guard.BLOCKING else Guard.ALWAYS_ON }
			if (Settings.Secure.getInt(context.contentResolver, LOCKDOWN, 0) == 1 && consent() == null) return Guard.BLOCKING
			return now.value.guard.takeIf { it != Guard.BLOCKING } ?: Guard.NONE
		}

	private fun refresh() {
		val state = JSONObject(engine.state())
		now.update { it.copy(server = word<Health>(state.text("server")), reason = reason(state), troubles = troubles(state.getJSONArray("troubles"))) }
	}

	/** That the server is in the local network is only a reason as long as this app may not go there. */
	private fun reason(o: JSONObject) = Reason.of(o.text("reason")).takeIf {
		it != Reason.LOCAL || context.checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED
	}

	// What the service tells.

	fun open(from: Tunnel) {
		service = from
		scope.launch {
			if (!apply()) end(Run.REVOKED)
		}
	}

	/** The user, or another VPN, has ended this one, which is not always on any more either. */
	fun revoked() {
		wanted = false
		now.update { it.copy(guard = Guard.NONE) }
		end(Run.REVOKED)
	}

	fun closed(from: Tunnel) {
		if (service == from) end(Run.OFF)
	}

	/** After the phone or the app has started anew. */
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
			connectivity.unregisterNetworkCallback(own)
			context.unregisterReceiver(installs)
			context.stopService(Intent(context, Keeper::class.java))
		}
		service.stopForeground(VpnService.STOP_FOREGROUND_REMOVE)
		service.stopSelf()
		now.value = Status(null, run, key = now.value.key, guard = now.value.guard)
	}

	/** Brings the engine and the system up to date with the routes. False when the VPN is not allowed. */
	private suspend fun apply(): Boolean = applying.withLock {
		val guard = guard
		now.update { it.copy(guard = guard) }
		val service = service ?: return true
		if (shape == null && !ready()) {
			end(Run.OFF)
			return true
		}
		val plan = plan(guard)
		// it may have ended meanwhile
		if (this.service != service) return true
		check(engine.setPolicy(plan.policy)) { "policy" }
		val new = plan.shape(context.packageName to Process.myUid())
		if (new == shape) return true
		val online = shape?.let { now.value.net } ?: (connectivity.activeNetwork != null)
		if (shape == null) connectivity.activeNetwork.let { tell(it, connectivity.getLinkProperties(it)) }
		// The one before goes on until this one is there.
		val tun = service.establish(new) ?: return false
		check(engine.start(tun.detachFd())) { "interface" }
		if (shape == null) {
			connectivity.registerBestMatchingNetworkCallback(NetworkDns.BELOW, network, Handler(Looper.getMainLooper()))
			connectivity.registerNetworkCallback(OWN, own, Handler(Looper.getMainLooper()))
			context.registerReceiver(installs, INSTALLS, Context.RECEIVER_NOT_EXPORTED)
			context.startService(Intent(context, Keeper::class.java))
		}
		shape = new
		wanted = true
		now.update { it.copy(run = Run.ON, net = online) }
		true
	}

	/** Gives the engine the server. False when there is none, or its key could not be read and has to be entered again. */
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
		return withContext(Dispatchers.Default) {
			Plan(routes, generation, guard == Guard.BLOCKING, Plan.user(Process.myUid()), bypass, known::find)
		}
	}

	// What the app asks for.

	/** Looks at the system's settings too: nothing tells of a change while the VPN is off, nor of a permission. */
	override suspend fun state(): Status {
		if (now.value.reason == Reason.LOCAL) {
			refresh()
			// it may be reached now
			if (now.value.reason != Reason.LOCAL) engine.moved()
		}
		if (now.value.guard != guard && !apply()) end(Run.REVOKED)
		return now.value
	}

	override fun states(from: Status?): Flow<Status?> = now

	override suspend fun routes() = Routes.read(prefs.getString(ROUTES, null).orEmpty())

	override suspend fun setRoutes(routes: Routes) {
		prefs.edit { putString(ROUTES, routes.text()).putLong(GENERATION, (prefs.getLong(GENERATION, 0) + 1) and MASK) }
		if (!apply()) end(Run.REVOKED)
	}

	override suspend fun server() = prefs.getString(HOST, null)?.let { Configured(it, prefs.getInt(PORT, 0), dns = prefs.getString(DNS, null)?.let { dns -> Resolver(dns, prefs.getString(BOOTSTRAP, null)) }) }

	override suspend fun key() = withContext(Dispatchers.IO) { vault.read().orEmpty() }

	override suspend fun setServer(server: Server) {
		withContext(Dispatchers.IO) { vault.write(server.key) }
		prefs.edit { putString(HOST, server.host).putInt(PORT, server.port.toInt()).putString(DNS, server.dns?.address).putString(BOOTSTRAP, server.dns?.bootstrap) }
		now.update { it.copy(key = true) }
		if (service != null) engine.setServer(server.host, server.port.toInt(), server.key, server.dns?.address, server.dns?.bootstrap)
	}

	private val bypass get() = prefs.getBoolean(Setting.LAN.word, false)

	override suspend fun options() = Options(mapOf(Setting.LAN to bypass), prefs.getString(REMOTE, null) ?: REMOTE_DNS)

	/** The rules have other numbers then. */
	override suspend fun set(setting: Setting, on: Boolean) {
		prefs.edit { putBoolean(setting.word, on).putLong(GENERATION, (prefs.getLong(GENERATION, 0) + 1) and MASK) }
		if (!apply()) end(Run.REVOKED)
	}

	override suspend fun setRemoteDns(address: String) {
		prefs.edit { putString(REMOTE, address) }
		if (service != null) engine.setRemoteDns(address)
	}

	override suspend fun test(server: Server): Int {
		val line = parse(runInterruptible(Dispatchers.IO) { engine.test(server.host, server.port.toInt(), server.key, server.dns?.address, server.dns?.bootstrap) })
		return line?.int("ms") ?: throw failure(line).let { if (it.reason == Reason.LOCAL) BackendException(it.problem, reason(line!!)) else it }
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

	/** The user may have allowed this app to see others since. Nothing tells of that. */
	override suspend fun packages(): List<Installed> {
		if (!apply()) end(Run.REVOKED)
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
		// ends the reading, and the writing with it
		awaitClose {
			try {
				Os.shutdown(mine.fileDescriptor, OsConstants.SHUT_RDWR)
			} catch (_: ErrnoException) {
				// the engine was first
			}
		}
	}.flowOn(Dispatchers.Main.immediate)

	override suspend fun clearFlows() = engine.clear()

	private companion object {
		/** Also when this app itself is outside, as it always is. */
		val OWN: NetworkRequest = NetworkRequest.Builder().removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
			.addTransportType(NetworkCapabilities.TRANSPORT_VPN).setIncludeOtherUidNetworks(true).build()

		/** `Settings.Secure.ALWAYS_ON_VPN_LOCKDOWN`, which apps may read. */
		const val LOCKDOWN = "always_on_vpn_lockdown"

		const val HOST = "host"
		const val PORT = "port"
		const val DNS = "dns"
		const val BOOTSTRAP = "bootstrap"
		const val REMOTE = "remote dns"
		const val ROUTES = "routes"
		const val ON = "on"
		const val GENERATION = "generation"
		/** The engine has 32 bits for it. */
		const val MASK = 0x7fffffffL

		val INSTALLS = IntentFilter().apply {
			addAction(Intent.ACTION_PACKAGE_ADDED)
			addAction(Intent.ACTION_PACKAGE_REMOVED)
			addDataScheme("package")
		}
	}
}
