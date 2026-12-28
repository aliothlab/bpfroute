// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.runningFold
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

enum class Run { OFF, STARTING, ON, HOLD, BAD, DOWN }
enum class Health { OK, UNRESOLVED, UNREACHABLE, SILENT }

data class Status(
	val version: String,
	val run: Run,
	val net: Boolean = true,
	/** Null until something has used the server. */
	val server: Health? = null,
	/** False when the app's data, and the server's key with it, were cleared. */
	val key: Boolean = true,
	/** By uid. */
	val troubles: Map<Int, Trouble> = emptyMap(),
)

/**
 * Since [since], [count] connections of an app in a row got no data through the proxy, though the
 * server works. The last one was to [name], if that is known.
 */
data class Trouble(val since: Long, val count: Int, val name: String?)

/** The server in the module's configuration. [mine] is true once the key is in the app's directory. */
data class Configured(val host: String, val port: Int, val mine: Boolean)

/** Why the module could not do what it was asked. */
enum class Problem {
	/** The user did not grant root access, or the device has none: KernelSU does not tell them apart. */
	ROOT, MISSING, OLD_MODULE, OLD_APP, KERNEL, CONFIG, CUSTOM, DOWN, STOPPED, UNRESOLVED, UNREACHABLE, SILENT, OTHER
}

class ModuleException(val problem: Problem) : Exception(problem.name)

/** A package that may use the network, as the system itself lists it. [path] is where its code is. */
data class Installed(val packageName: String, val uid: Int, val path: String?)

data class Line(val n: Int, val text: String, val kind: String)

data class Rules(val gen: Long?, val lines: List<Line>)

/** Runs one of the module's commands as root. */
interface Shell {
	/** Everything the command printed, and its exit code. */
	suspend fun run(args: String, input: String): Pair<List<String>, Int>

	/** The lines as they are printed, until the collector stops. Ends when the command does. */
	fun follow(args: String): Flow<String>
}

/** The commands in interface.md. */
class Module(private val shell: Shell) {
	private suspend fun ask(args: String, input: String = ""): List<JSONObject> {
		val (out, code) = shell.run("app $args", input)
		val lines = out.mapNotNull(::parse)
		if (code == 0) return lines
		throw ModuleException(
			when {
				code == NO_ROOT -> Problem.ROOT
				code == NOT_FOUND -> Problem.MISSING
				else -> problem(lines.lastOrNull())
			},
		)
	}

	private suspend fun one(args: String, type: String, input: String = "") =
		ask(args, input).find { it.optString("t") == type } ?: throw ModuleException(Problem.OLD_MODULE)

	suspend fun state() = ask("state").fold(null, ::read) ?: throw ModuleException(Problem.OLD_MODULE)

	/** Goes on from what is known. */
	fun states(from: Status? = null): Flow<Status?> = shell.follow("app state --follow").mapNotNull(::parse).runningFold(from, ::read).drop(1)

	suspend fun routes(): Routes {
		val o = one("routes", "routes")
		val apps = o.getJSONArray("apps")
		return Routes(
			Route.of(o.getString("default")) ?: Route.PROXY,
			(0..<apps.length()).map(apps::getJSONObject)
				.mapNotNull { a -> Route.of(a.getString("route"))?.let { a.getString("app") to it } }.toMap(),
		)
	}

	suspend fun setRoutes(routes: Routes) = ask("routes set", routes.text()).let {}

	suspend fun server(): Configured? = one("server", "server").let { o ->
		o.text("host")?.let { Configured(it, o.getInt("port"), o.text("key") == "app") }
	}

	suspend fun setServer(server: Server) = ask("server set", server.text()).let {}

	/** Moves the key of a server that is already configured into the app's directory. */
	suspend fun adopt() = ask("server adopt").let {}

	/** Milliseconds for one real request through [server]. */
	suspend fun test(server: Server) = one("server test", "test", server.text()).getInt("ms")

	/** Returns early when something else stops it meanwhile, which is not a failure. */
	suspend fun start() {
		try {
			ask("start")
		} catch (e: ModuleException) {
			if (e.problem != Problem.STOPPED) throw e
		}
	}

	suspend fun stop() = ask("stop").let {}

	/** Also what the system does not show to this app. */
	suspend fun packages(): List<Installed> = one("packages", "packages").getJSONArray("apps").let { all ->
		(0..<all.length()).map(all::getJSONObject).map { Installed(it.getString("app"), it.getInt("uid"), it.text("path")) }
	}

	suspend fun rules(): Rules {
		val lines = ask("rules")
		return Rules(
			lines.find { it.optString("t") == "rules" }?.long("gen"),
			lines.filter { it.optString("t") == "rule" }.map { Line(it.getInt("n"), it.getString("text"), it.getString("kind")) },
		)
	}

	fun flows(): Flow<String> = shell.follow("app flows --follow")

	suspend fun clearFlows() = ask("flows clear").let {}

	companion object {
		const val VERSION = 1

		/** Not an exit code: su itself could not be run. */
		const val NO_ROOT = -1
		private const val NOT_FOUND = 127

		/** What is known after one more line. */
		private fun read(before: Status?, o: JSONObject) = when (o.optString("t")) {
			"state" -> status(o).copy(troubles = before?.troubles.orEmpty())
			"troubles" -> before?.copy(troubles = troubles(o.getJSONArray("apps")))
			else -> before
		}

		private fun troubles(all: JSONArray) = (0..<all.length()).map(all::getJSONObject)
			.associate { it.getInt("uid") to Trouble(it.getLong("since"), it.getInt("count"), it.text("name")) }

		private fun status(o: JSONObject): Status {
			if (o.optInt("v") > VERSION) throw ModuleException(Problem.OLD_APP)
			return Status(
				o.optString("version"),
				word<Run>(o.text("run")) ?: Run.OFF,
				o.optBoolean("net", true),
				word<Health>(o.text("server")),
				o.text("key") != "missing",
			)
		}

		private fun problem(o: JSONObject?) = when (val code = o?.text("code")) {
			null -> Problem.OLD_MODULE
			else -> word<Problem>(code) ?: Problem.OTHER
		}
	}
}

fun parse(line: String): JSONObject? = try {
	JSONObject(line)
} catch (_: JSONException) {
	null
}

private inline fun <reified T : Enum<T>> word(s: String?) = enumValues<T>().find { it.name.lowercase() == s }

internal fun JSONObject.text(name: String) = if (isNull(name)) null else getString(name)

internal fun JSONObject.long(name: String) = if (isNull(name)) null else getLong(name)

internal fun JSONObject.int(name: String) = if (isNull(name)) null else getInt(name)
