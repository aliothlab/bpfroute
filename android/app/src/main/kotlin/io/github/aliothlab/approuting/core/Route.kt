// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

/** Route of the traffic of an app. [word] is its name in the interface of the module. */
enum class Route(val word: String) {
	PROXY("proxy"), DIRECT("direct"), LAN("lan-only"), BLOCK("no-network");

	/** Parts of the system do not work with these routes. */
	val denies get() = this == LAN || this == BLOCK

	companion object {
		/** Unknown routes, such as "block" of version 0.1, block the app. */
		fun of(word: String) = entries.find { it.word == word } ?: BLOCK
	}
}

const val PER_USER = 100_000
const val FIRST_APP = 10_000
const val SYSTEM_UID = 1_000

/** Name of a package in the routes, for the user that [uid] belongs to. */
fun key(packageName: String, uid: Int) = "$packageName@${uid / PER_USER}"

/**
 * Routes configured by the user: the default, and packages with a different route by their [key]. Packages in [lan] can
 * access the local network while they use the proxy.
 */
data class Routes(val default: Route = Route.PROXY, val apps: Map<String, Route> = emptyMap(), val lan: Set<String> = emptySet()) {
	/** The route set for an app, or null if it uses the default. The first matching rule applies. */
	fun own(app: App): Route? = app.keys.mapNotNull(apps::get).maxByOrNull(ORDER::indexOf)

	fun effective(app: App) = own(app) ?: default

	fun with(chosen: Collection<App>, route: Route?): Routes {
		val apps = apps.toMutableMap()
		for (app in chosen) {
			apps -= app.keys.toSet()
			if (route != null) apps[app.keys.first()] = route
		}
		return copy(apps = apps)
	}

	fun opensLan(app: App) = app.keys.any(lan::contains)

	fun withLan(chosen: Collection<App>, on: Boolean) =
		copy(lan = lan - chosen.flatMap(App::keys).toSet() + if (on) chosen.map { it.keys.first() } else emptyList())

	/** The routes in effect where [Route.LAN] and [lan] are not available. */
	fun withoutLan(): Routes {
		fun of(route: Route) = if (route == Route.LAN) Route.BLOCK else route
		return copy(default = of(default), apps = apps.mapValues { of(it.value) }, lan = emptySet())
	}

	/** Input of `app routes set`. */
	fun text() = buildString {
		append("default ${default.word}\n")
		for ((key, route) in apps.toSortedMap()) append("${route.word} $key\n")
		for (key in lan.sorted()) append("$LAN $key\n")
		append("end\n")
	}

	companion object {
		private const val LAN = "lan"

		/** In reverse order of the rules. */
		val ORDER = listOf(Route.PROXY, Route.DIRECT, Route.LAN, Route.BLOCK)

		/** Parses the result of [text]. */
		fun read(text: String): Routes {
			val words = text.lineSequence().map { it.split(' ') }.filter { it.size == 2 }.toList()
			return Routes(
				words.find { it[0] == "default" }?.let { Route.of(it[1]) } ?: Route.PROXY,
				words.filter { it[0] != "default" && it[0] != LAN }.associate { it[1] to Route.of(it[0]) },
				words.filter { it[0] == LAN }.map { it[1] }.toSet(),
			)
		}
	}
}

/** Components required for calls, messages and public Wi-Fi networks. */
enum class Role { PHONE, NETWORK, PORTAL }

/** [process] is the default process of the package. */
data class Member(val packageName: String, val label: String, val process: String = packageName)

/** All packages with the same UID, usually a single app. One row in the list. */
data class App(
	val uid: Int,
	val label: String,
	/** The first one represents the others. */
	val members: List<Member>,
	/**
	 * Part of the system image, even if updated, and has no launcher icon. Hidden unless the user shows system apps.
	 */
	val preinstalled: Boolean = false,
	val clone: Boolean = false,
	/** 0 if it is part of the system image, null if unknown. */
	val installed: Long? = 0,
	val role: Role? = null,
	val sound: Sound = Sound.NONE,
	/** Disabled by the user or the system. Hidden unless the user shows it. */
	val disabled: Boolean = false,
) {
	val appId get() = uid % PER_USER
	/** The core of the system also sets the clock, which must be correct for connections to the server. */
	val core get() = appId == SYSTEM_UID
	val shared get() = members.size > 1
	/** The member that runs in [process], if it is unique. "name:part" belongs to "name". */
	fun member(process: String) = members.singleOrNull { it.process == process.substringBefore(':') }

	val keys get() = members.map { key(it.packageName, uid) }
}

/** Pinyin of a name for the search: all syllables, and only the initials. */
data class Sound(val full: String, val initials: String) {
	companion object {
		val NONE = Sound("", "")

		fun of(latin: String): Sound {
			val syllables = latin.lowercase().split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }
			return Sound(syllables.joinToString(""), syllables.joinToString("") { it.take(1) })
		}
	}
}
