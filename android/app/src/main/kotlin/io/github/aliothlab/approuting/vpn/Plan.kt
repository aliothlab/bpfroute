// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import io.github.aliothlab.approuting.core.Line
import io.github.aliothlab.approuting.core.PER_USER
import io.github.aliothlab.approuting.core.Route
import io.github.aliothlab.approuting.core.Routes
import org.json.JSONArray
import org.json.JSONObject

/** Apps included in the VPN: only [only], or all except [except]. Without [lan], the local network is excluded. */
data class Shape(val only: Map<String, Int> = emptyMap(), val except: Map<String, Int> = emptyMap(), val lan: Boolean = true)

/**
 * Converts the routes to rules for the user interface and the engine, and determines the apps included in the VPN. A
 * rule for a package applies to all packages with the same UID.
 */
class Plan(
	routes: Routes, private val generation: Long, private val blocking: Boolean,
	/** Whether the system blocks all traffic of apps outside the VPN, including their DNS queries. */
	private val sealed: Boolean,
	private val user: Int,
	find: (String) -> Place?,
) {
	private class Rule(val key: String, val route: Route, val place: Place?)

	private val other = routes.default
	private val rules = routes.apps.entries.sortedWith(compareBy({ -Routes.ORDER.indexOf(it.value) }, { it.key })).map { (key, route) ->
		Rule(key, route, key.substringBefore('@').takeIf { key.substringAfter('@') == "$user" }?.let(find))
	}

	/** The first rule that matches each UID, and its number. */
	private val first = buildMap {
		rules.forEachIndexed { i, rule -> if (rule.place != null) putIfAbsent(rule.place.uid, i) }
	}

	val lines = buildList {
		for (rule in rules) add(Line(size + 1, "app(${rule.key.removeSuffix("@0")}) -> ${rule.route.out}", "app"))
		add(Line(size + 1, "final -> ${other.out}", "final"))
	}

	/** The policy for the engine. */
	val policy get() = JSONObject()
		.put("gen", generation)
		.put("default", verdict(other, lines.size))
		.put("apps", JSONObject().also { all -> for ((uid, i) in first) all.put("$uid", verdict(rules[i].route, i + 1)) })
		.toString()

	/**
	 * Direct apps are excluded from the VPN. If the system blocks connections without VPN, they must be included, and
	 * the engine connects directly on their behalf. Apps without network access are excluded if the system then blocks
	 * them, as they notice this and do not try to connect again and again. This only applies to routes of single apps:
	 * the system does not block root, so everything that uses the default route is included. Apps that are not visible to
	 * this one can neither be excluded nor be the only ones included.
	 */
	fun shape(self: Pair<String, Int>): Shape {
		val inside = first.filter { (uid, i) -> uid != self.second && rules[i].route != Route.DIRECT }.keys
		val seen = seen(inside)
		val shape = when {
			blocking -> Shape(except = (if (sealed) seen(all { it.denies }) else emptyMap()) + self)
			other == Route.DIRECT && (inside.isEmpty() || seen.size < inside.size) -> Shape(except = mapOf(self))
			other == Route.DIRECT -> Shape(only = seen)
			else -> Shape(except = seen(all { it == Route.DIRECT }) + self)
		}
		// If all apps are direct, the VPN still includes all of them, as an empty list of apps is not possible. The
		// engine cannot connect to the local network on their behalf.
		val direct = !blocking && other == Route.DIRECT && inside.isEmpty()
		return shape.copy(lan = !direct)
	}

	private fun all(match: (Route) -> Boolean) = first.filterValues { match(rules[it].route) }.keys

	/** One visible package for each of [uids], if there is one. */
	private fun seen(uids: Set<Int>) = uids.mapNotNull { uid ->
		rules.find { it.place == Place(uid) }?.let { it.key.substringBefore('@') to uid }
	}.toMap()

	private fun verdict(route: Route, n: Int) = JSONArray().put(route.out).put(n)

	/** The engine does not allow access to the local network, so [Route.LAN] only rejects traffic. */
	private val Route.out get() = if (denies) "reject" else word

	companion object {
		fun user(uid: Int) = uid / PER_USER
	}
}
