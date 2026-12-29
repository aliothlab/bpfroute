// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import org.json.JSONObject

/** One connection, or all the times an app was refused the same one. Times are Unix seconds. */
data class Connection(
	val id: Long,
	val time: Long,
	/** Differs from [time] only when it was refused more than once. */
	val last: Long,
	/** How many times it was refused: 0 for one that was let through. */
	val refused: Int,
	val protocol: String,
	val address: String,
	val port: Int,
	val uid: Int,
	val forUid: Int?,
	/** Null when a rule rejects it. One that was to use the proxy is also refused while there is none. */
	val route: Route?,
	val rule: Int?,
	val gen: Long?,
	val name: String?,
	/** The full name of the process that made it, when that could still be found out. */
	val process: String?,
	/** Why it was refused although its route would let it go. */
	val why: Why?,
	val open: Boolean,
) {
	/** The name that was looked up, or else the address. */
	val host get() = name ?: address
	/** What became of it, whatever the route of the app is now: null when it was rejected. */
	val outcome get() = route.takeIf { refused == 0 }
	val dns get() = port == 53
	/** Only TCP and UDP have ports. */
	val endpoint get() = if (port == 0) address else if (':' in address) "[$address]:$port" else "$address:$port"
}

/** By the engine's words for them. */
enum class Why {
	/** It is for those on the same link, whom a proxy does not reach. */
	LINK,
	/** It is for the local network, which this app does not open to others. */
	LAN,
	/** It is neither TCP nor UDP. */
	PROTOCOL,
	/** There are too many connections. */
	FULL
}

/** What shares a host and an outcome, newest first. */
data class Host(val name: String, val outcome: Route?, val connections: List<Connection>) {
	val last get() = connections.first().last
	val dns get() = connections.all { it.dns }
}

/**
 * Follows `app flows`. What is refused has a limit of its own, as in the module, so that an app that
 * keeps trying does not push out what others did. Not thread-safe.
 */
class Flows {
	private val made = LinkedHashMap<Long, Connection>()
	private val refused = LinkedHashMap<Long, Connection>()
	private var outs = emptyMap<Int, Route?>()

	/** True after the connections from before the page was opened have all been read. */
	var ready = false
		private set

	fun add(line: String) {
		val o = parse(line) ?: return
		when (o.optString("t")) {
			"hello" -> hello(o)
			"begin" -> made.add(read(o, o.getLong("ts"), 0), MADE)
			"refused" -> refused.add(read(o, o.getLong("last"), o.getInt("count")), REFUSED)
			"end" -> o.getLong("id").let { id -> made.computeIfPresent(id) { _, c -> c.copy(open = false) } }
			"now" -> ready = true
		}
	}

	fun all(): List<Connection> = (made.values.reversed() + refused.values.reversed()).sortedByDescending { it.last }

	fun clear() {
		made.clear()
		refused.clear()
	}

	private fun hello(o: JSONObject) {
		clear()
		ready = false
		val all = o.getJSONObject("outs")
		outs = all.keys().asSequence().associate { n ->
			n.toInt() to when (all.getJSONObject(n).getString("type")) {
				"direct" -> Route.DIRECT
				"reject" -> null
				else -> Route.PROXY
			}
		}
	}

	private fun read(o: JSONObject, last: Long, refused: Int) = Connection(
		id = o.getLong("id"), time = o.getLong("ts"), last = last, refused = refused, protocol = o.getString("proto").uppercase(),
		address = o.getString("dst"), port = o.getInt("dport"), uid = o.getInt("uid"), forUid = o.int("for_uid"), route = outs[o.getInt("out")],
		rule = o.int("rule"), gen = o.long("gen"), name = o.text("name"), process = o.text("process"), why = word<Why>(o.text("why")), open = refused == 0,
	)

	/** The one that changed last is the last. */
	private fun LinkedHashMap<Long, Connection>.add(c: Connection, limit: Int) {
		putLast(c.id, c)
		if (size > limit) pollFirstEntry()
	}

	private companion object {
		const val MADE = 16_384
		const val REFUSED = 4_096
	}
}

fun List<Connection>.hosts() = groupBy { it.host to it.outcome }.map { (key, all) -> Host(key.first, key.second, all) }
