// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.runningFold
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

enum class Run { OFF, STARTING, ON, HOLD, BAD, DOWN, REVOKED }
enum class Health {
	OK, UNRESOLVED, UNREACHABLE,
	/** Unreachable, and the server is in the local network, for which this app does not have the permission. */
	LOCAL,
	SILENT
}

/** What happens to the module after a reboot. */
enum class Kept {
	OK,
	/** It is activated, or updated to the version in this app. */
	RESTART,
	/** The user has disabled or removed it in KernelSU. */
	DISABLED, REMOVED,
	/** Its files are corrupt. */
	CORRUPT
}

data class Status(
	/** Version of the module. */
	val version: String?,
	val run: Run,
	val kept: Kept = Kept.OK,
	/** Differs from the version in this app. */
	val stale: Boolean = false,
	val net: Boolean = true,
	/** Null until the server has been used. */
	val server: Health? = null,
	/** Reason for [Health.UNRESOLVED]. */
	val reason: Reason? = null,
	/** False if the data of the app was cleared, including the server key. */
	val key: Boolean = true,
	/** By UID. */
	val troubles: Map<Int, Trouble> = emptyMap(),
	/** Null if it is unknown. */
	val denial: Denial? = null,
	/** With [Denial.BLOCKED], UIDs whose traffic the system does not block completely. */
	val privileged: Set<Int> = emptySet(),
	/** Settings of the system for this app as a VPN. Null in the other mode. */
	val guard: Guard? = null,
	/** UIDs of uninstalled apps. Empty in the other mode, where the list of apps is complete. */
	val removed: Set<Int> = emptySet(),
) {
	/** Whether the system keeps the VPN running, so that this app cannot stop it. */
	val guarded get() = guard != null && guard != Guard.NONE

	/** How [Route.BLOCK] applies to [uids], or to everything without a route of its own if they are empty. */
	fun denial(uids: Set<Int>) = if (denial == Denial.BLOCKED && (uids.isEmpty() || uids.any(privileged::contains))) Denial.REJECTED else denial

	/** Whether direct connections bypass the VPN, so that they are not recorded. */
	val open get() = guard != null && guard != Guard.BLOCKING
}

/** How apps with [Route.BLOCK] are kept from the network. */
enum class Denial {
	/** The system reports to them that there is no network. */
	OFFLINE,
	/** The system blocks them. This is not possible for all apps, see [Status.denial]. */
	BLOCKED,
	/** Their connections are rejected. */
	REJECTED
}

/** Always-on VPN, and whether connections without VPN are blocked. */
enum class Guard { NONE, ALWAYS_ON, BLOCKING }

/**
 * The last [count] connections of an app through the proxy, starting at [since], received no data although the server
 * works. [name] is the destination of the last one, if known.
 */
data class Trouble(val since: Long, val count: Int, val name: String?)

/** The current server. [mine] is true if the key is stored in the directory of the app. */
data class Configured(val host: String, val port: Int, val mine: Boolean = true, val dns: Resolver? = null)

/** Why a request to the module has failed. */
enum class Problem {
	/** Root access was denied or is not available. KernelSU does not distinguish these cases. */
	ROOT,
	/** The module is not installed. */
	MISSING,
	/** The installed module does not support this app. */
	FOREIGN,
	/** Reported by the installer: KernelSU is missing or not supported. */
	KERNELSU, LATE_LOAD,
	/** The installation has failed for another reason. */
	INSTALL,
	/** The other mode is available after a reboot. */
	RESTART,
	KERNEL, CONFIG, CUSTOM, DOWN, STOPPED,
	/** Same as in [Health]. */
	UNRESOLVED, UNREACHABLE, LOCAL, SILENT,
	/** The user has denied the VPN permission. */
	CONSENT,
	/** This app is configured as always-on VPN. */
	ALWAYS_ON,
	OTHER
}

class BackendException(val problem: Problem, val reason: Reason? = null) : Exception(problem.name)

/** A package with network access, as listed by the system. [path] is the location of its code. */
data class Installed(val packageName: String, val uid: Int, val path: String?)

data class Line(val n: Int, val text: String, val kind: String)

data class Rules(val gen: Long?, val lines: List<Line>)

/** Runs commands of the module as root. */
interface Shell {
	/** Returns the output of the command and its exit code. */
	suspend fun run(args: String, input: String): Pair<List<String>, Int>

	/** Emits the output line by line, until the collector or the command stops. */
	fun follow(args: String): Flow<String>

	/** Version of the module in this app. */
	suspend fun packed(): String

	/** Installs the module in this app. The result is that of [run]. */
	suspend fun install(): Pair<List<String>, Int>

	/** Whether the module or parts of it are installed. */
	suspend fun present(): Boolean

	/** Enables the module again after the user has disabled or removed it in KernelSU. */
	suspend fun restore(): Int

	/** Reboots the phone. */
	suspend fun restart(): Int
}

/** Implements the commands in interface.md. */
class Module(private val shell: Shell, private val keyFile: File) : Backend {
	override val seesAll = true
	override val opensLan = true

	private val preparing = Mutex()

	/** Version of the module in this app, once it is known to match. */
	private var packed: String? = null

	/** The installation has failed, and is only repeated on request of the user. */
	private var refused = false

	private suspend fun ask(args: String, input: String = ""): List<JSONObject> {
		val (out, code) = shell.run("app $args", input)
		val lines = out.mapNotNull(::parse)
		if (code == 0) return lines
		throw when (code) {
			NO_ROOT -> BackendException(Problem.ROOT)
			NOT_FOUND -> BackendException(Problem.MISSING)
			else -> failure(lines.lastOrNull())
		}
	}

	private suspend fun one(args: String, type: String, input: String = "") =
		ask(args, input).find { it.optString("t") == type } ?: throw BackendException(Problem.FOREIGN)

	override suspend fun state() = ask("state").fold(null, ::read) ?: throw BackendException(Problem.FOREIGN)

	/** Not cancellable, as an incomplete installation is worse than an old version. */
	override suspend fun prepare(install: Boolean, began: () -> Unit) = withContext(NonCancellable) { preparing.withLock { ready(install, began) } }

	private suspend fun ready(install: Boolean, began: () -> Unit): Status {
		val version = packed ?: shell.packed().also { packed = it }
		val now = try {
			state()
		} catch (e: BackendException) {
			// If there are no files, the user has removed the module.
			if (e.problem != Problem.FOREIGN && (e.problem != Problem.MISSING || !install && !shell.present())) throw e
			null
		}
		if (now != null) {
			val off = now.kept == Kept.DISABLED || now.kept == Kept.REMOVED
			// The installation would enable it again.
			if (off && !install) return now
			if (now.version == version && now.kept != Kept.CORRUPT) {
				if (off) shell.restore()
				return if (off) state() else now
			}
			if (refused && !install || now.kept == Kept.RESTART && now.run != Run.DOWN) return now
		} else if (refused && !install) throw BackendException(Problem.INSTALL)
		began()
		val (out, code) = shell.install()
		// KernelSU does not report whether the script run after an update has failed.
		val after = try {
			state()
		} catch (_: BackendException) {
			null
		}
		refused = after == null || after.stale && after.kept != Kept.RESTART || after.kept == Kept.CORRUPT
		if (after != null && (!refused || now != null && !install)) return after
		throw BackendException(if (code == NOT_FOUND) Problem.KERNELSU else out.mapNotNull(::parse).lastOrNull()?.let(::failure)?.problem?.takeIf { it != Problem.OTHER } ?: Problem.INSTALL)
	}

	override suspend fun restore() = check(shell.restore())

	override suspend fun restart() = check(shell.restart())

	private fun check(code: Int) {
		if (code != 0) throw BackendException(if (code == NO_ROOT) Problem.ROOT else Problem.OTHER)
	}

	override fun states(from: Status?): Flow<Status?> = shell.follow("app state --follow").mapNotNull(::parse).runningFold(from, ::read).drop(1)

	override suspend fun routes(): Routes {
		val o = one("routes", "routes")
		val apps = o.getJSONArray("apps")
		return Routes(
			Route.of(o.getString("default")),
			(0..<apps.length()).map(apps::getJSONObject).associate { it.getString("app") to Route.of(it.getString("route")) },
			o.getJSONArray("lan").let { lan -> (0..<lan.length()).map(lan::getString) }.toSet(),
		)
	}

	override suspend fun setRoutes(routes: Routes) = ask("routes set", routes.text()).let {}

	override suspend fun server(): Configured? = one("server", "server").let { o ->
		o.text("host")?.let { Configured(it, o.getInt("port"), o.text("key") == "app", o.text("dns")?.let { dns -> Resolver(dns, o.text("dns-resolver")) }) }
	}

	override suspend fun key() = withContext(Dispatchers.IO) { if (keyFile.canRead()) keyFile.readText().trim() else "" }

	override suspend fun setServer(server: Server) = ask("server set", server.text()).let {}

	/** Moves the key of an existing server to the directory of the app. */
	override suspend fun adopt() = ask("server adopt").let {}

	override suspend fun test(server: Server) = one("server test", "test", server.text()).getInt("ms")

	override suspend fun options() = one("options", "options").let { o ->
		Options(Setting.entries.filterNot { o.isNull(it.word) }.associateWith { o.getBoolean(it.word) }, o.text("proxy-dns"))
	}

	override suspend fun set(setting: Setting, on: Boolean) = ask("options set", "${setting.word} ${if (on) "on" else "off"}\nend\n").let {}

	override suspend fun setRemoteDns(address: String) = ask("options set", "proxy-dns $address\nend\n").let {}

	/** Returns early if it is stopped in the meantime, which is not a failure. */
	override suspend fun start() {
		try {
			ask("start")
		} catch (e: BackendException) {
			if (e.problem != Problem.STOPPED) throw e
		}
	}

	override suspend fun stop() = ask("stop").let {}

	override suspend fun packages(): List<Installed> = one("packages", "packages").getJSONArray("apps").let { all ->
		(0..<all.length()).map(all::getJSONObject).map { Installed(it.getString("app"), it.getInt("uid"), it.text("path")) }
	}

	override suspend fun rules(): Rules {
		val lines = ask("rules")
		return Rules(
			lines.find { it.optString("t") == "rules" }?.long("gen"),
			lines.filter { it.optString("t") == "rule" }.map { Line(it.getInt("n"), it.getString("text"), it.getString("kind")) },
		)
	}

	override fun flows(): Flow<String> = shell.follow("app flows --follow")

	override suspend fun clearFlows() = ask("flows clear").let {}

	companion object {
		const val VERSION = 1

		/** Not an exit code: su could not be run. */
		const val NO_ROOT = -1
		private const val NOT_FOUND = 127
	}

	/** Returns the state after processing another line. */
	private fun read(before: Status?, o: JSONObject) = when (o.optString("t")) {
		"state" -> status(o).copy(troubles = before?.troubles.orEmpty())
		"troubles" -> before?.copy(troubles = troubles(o.getJSONArray("apps")))
		else -> before
	}

	private fun status(o: JSONObject): Status {
		if (o.optInt("v") != VERSION) throw BackendException(Problem.FOREIGN)
		val version = o.optString("version")
		return Status(
			version,
			word<Run>(o.text("run")) ?: Run.OFF,
			word<Kept>(o.text("module")) ?: Kept.OK,
			packed.let { it != null && it != version },
			o.optBoolean("net", true),
			word<Health>(o.text("server")),
			Reason.of(o.text("reason")),
			o.text("key") != "missing",
			denial = (o.opt("no-network") as? Boolean)?.let { if (it) Denial.OFFLINE else Denial.REJECTED },
		)
	}
}

/** Converts an error message to an exception. */
internal fun failure(o: JSONObject?) = when (val code = o?.text("code")) {
	null -> BackendException(Problem.FOREIGN)
	else -> BackendException(word<Problem>(code.replace('-', '_')) ?: Problem.OTHER, Reason.of(o.text("reason")))
}

internal fun troubles(all: JSONArray) = (0..<all.length()).map(all::getJSONObject)
	.associate { it.getInt("uid") to Trouble(it.getLong("since"), it.getInt("count"), it.text("name")) }

fun parse(line: String): JSONObject? = try {
	JSONObject(line)
} catch (_: JSONException) {
	null
}

internal inline fun <reified T : Enum<T>> word(s: String?) = enumValues<T>().find { it.name.lowercase() == s }

internal fun JSONObject.text(name: String) = if (isNull(name)) null else getString(name)

internal fun JSONObject.long(name: String) = if (isNull(name)) null else getLong(name)

internal fun JSONObject.int(name: String) = if (isNull(name)) null else getInt(name)
