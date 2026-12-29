// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import io.github.aliothlab.approuting.core.Line
import io.github.aliothlab.approuting.core.PER_USER
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Routes
import org.json.JSONArray
import org.json.JSONObject

/** What the VPN takes: these packages and their uids, or all but these. */
data class Shape(val only: Map<String, Int> = emptyMap(), val except: Map<String, Int> = emptyMap())

/**
 * The routes as rules: what the user reads, what the engine follows, and which apps the system
 * hands over. A rule for a package counts for all that share its uid.
 */
class Plan(routes: Routes, private val generation: Long, private val blocking: Boolean, private val user: Int, uid: (String) -> Int?) {
	private class Rule(val key: String, val route: Route, val uid: Int?)

	private val other = routes.default
	private val rules = routes.apps.entries.sortedWith(compareBy({ -Routes.ORDER.indexOf(it.value) }, { it.key })).map { (key, route) ->
		Rule(key, route, key.substringBefore('@').takeIf { key.substringAfter('@') == "$user" }?.let(uid))
	}

	/** The first rule that names the uid, and its number. */
	private val first = buildMap {
		rules.forEachIndexed { i, rule -> if (rule.uid != null) putIfAbsent(rule.uid, i) }
	}

	val lines = buildList {
		// These addresses never come to the VPN. The system rejects them itself while it blocks what is outside of it.
		add(Line(1, "daddr(@private) -> ${if (blocking) "reject" else "direct"}", "lan"))
		for (rule in rules) add(Line(size + 1, "app(${rule.key.removeSuffix("@0")}) -> ${rule.route.out}", "app"))
		add(Line(size + 1, "final -> ${other.out}", "final"))
	}

	/** What the engine reads. */
	val policy get() = JSONObject()
		.put("gen", generation)
		.put("default", verdict(other, lines.size))
		.put("apps", JSONObject().also { all -> for ((uid, i) in first) all.put("$uid", verdict(rules[i].route, i + 2)) })
		.toString()

	/**
	 * An app that connects directly is best left outside of the VPN. While the system blocks all
	 * that is outside, that would cut it off, so the engine connects for it.
	 */
	fun shape(self: Pair<String, Int>): Shape {
		val inside = packages { it != Route.DIRECT }.filterValues { it != self.second }
		return when {
			blocking || other == Route.DIRECT && inside.isEmpty() -> Shape(except = mapOf(self))
			other == Route.DIRECT -> Shape(only = inside)
			else -> Shape(except = packages { it == Route.DIRECT } + self)
		}
	}

	private fun packages(of: (Route) -> Boolean) =
		first.filterValues { of(rules[it].route) }.map { (uid, i) -> rules[i].key.substringBefore('@') to uid }.toMap()

	private fun verdict(route: Route, n: Int) = JSONArray().put(route.out).put(n)

	/** The local network does not come through here, so nothing is left of [Route.LAN] but what it rejects. */
	private val Route.out get() = if (denies) "reject" else word

	companion object {
		fun user(uid: Int) = uid / PER_USER
	}
}
