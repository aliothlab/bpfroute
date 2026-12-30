// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import org.json.JSONObject

/** A connection, or repeated rejections of the same one. Times are in Unix seconds. */
data class Connection(
	val id: Long,
	val time: Long,
	/** Only differs from [time] if it was rejected more than once. */
	val last: Long,
	/** Number of rejections, or 0 if it was allowed. */
	val refused: Int,
	val protocol: String,
	val address: String,
	val port: Int,
	val uid: Int,
	val forUid: Int?,
	/** Null if rejected by a rule. A proxied connection is also rejected if the proxy is unavailable. */
	val route: Route?,
	val rule: Int?,
	val gen: Long?,
	val name: String?,
	/** The full name of the process that created it, if it could be determined. */
	val process: String?,
	/** Why it was rejected although the route allows it. */
	val why: Why?,
	val open: Boolean,
) {
	/** The domain, or the address if it is unknown. */
	val host get() = name ?: address
	/** How it was routed, regardless of the current route of the app. Null if it was rejected. */
	val outcome get() = route.takeIf { refused == 0 }
	val dns get() = port == 53
	/** Only TCP and UDP have ports. */
	val endpoint get() = if (port == 0) address else if (':' in address) "[$address]:$port" else "$address:$port"
}

/** Names as used by the engine. */
enum class Why {
	/** The destination is only valid on the link, and cannot be reached through a proxy. */
	LINK,
	/** The destination is in the local network, for which this app would bypass the permission of the other app. */
	LAN,
	/** Neither TCP nor UDP. */
	PROTOCOL,
	/** Too many connections. */
	FULL
}

/** Connections with the same host and outcome, newest first. */
data class Host(val name: String, val outcome: Route?, val connections: List<Connection>) {
	val last get() = connections.first().last
	val dns get() = connections.all { it.dns }
}

/**
 * Processes the output of `app flows`. Rejected connections have a separate limit, as in the module, so that repeated
 * attempts of one app do not displace connections of others. Not thread-safe.
 */
class Flows {
	private val made = LinkedHashMap<Long, Connection>()
	private val refused = LinkedHashMap<Long, Connection>()
	private var outs = emptyMap<Int, Route?>()

	/** Set when all connections from before the page was opened have been read. */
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

	/** The most recently modified entry is last. */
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
