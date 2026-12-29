// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

/** Where an app's traffic goes. [word] is how the module spells it. */
enum class Route(val word: String) {
	PROXY("proxy"), DIRECT("direct"), LAN("lan-only"), BLOCK("block");

	/** Parts of the system stop working with these. */
	val denies get() = this == LAN || this == BLOCK

	companion object {
		fun of(word: String) = entries.find { it.word == word }
	}
}

const val PER_USER = 100_000
const val FIRST_APP = 10_000
const val SYSTEM_UID = 1_000

/** What the user chose: a default, and the packages that differ from it as "package@user". */
data class Routes(val default: Route = Route.PROXY, val apps: Map<String, Route> = emptyMap()) {
	/** The setting of an app, or null when it follows the default. The first matching rule wins. */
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

	/** The input of `app routes set`. */
	fun text() = buildString {
		append("default ${default.word}\n")
		for ((key, route) in apps.toSortedMap()) append("${route.word} $key\n")
		append("end\n")
	}

	companion object {
		/** The rules are checked in the opposite order. */
		val ORDER = listOf(Route.PROXY, Route.DIRECT, Route.LAN, Route.BLOCK)

		/** What [text] wrote. */
		fun read(text: String): Routes {
			val words = text.lineSequence().map { it.split(' ') }.filter { it.size == 2 }.toList()
			fun route(word: String) = Route.of(word) ?: Route.BLOCK
			return Routes(
				words.find { it[0] == "default" }?.let { route(it[1]) } ?: Route.PROXY,
				words.filter { it[0] != "default" }.associate { it[1] to route(it[0]) },
			)
		}
	}
}

/** What a component does for calls, messages and public Wi-Fi networks. */
enum class Role { PHONE, NETWORK, PORTAL }

/** [process] is the one that its code runs in unless it says otherwise. */
data class Member(val packageName: String, val label: String, val process: String = packageName)

/** Everything that shares a uid: normally one app, and one row in the list. */
data class App(
	val uid: Int,
	val label: String,
	/** The first one stands for the others. */
	val members: List<Member>,
	/** Came with the system, updated since or not, and has no icon to open it. Hidden until the user asks for system apps. */
	val preinstalled: Boolean = false,
	val clone: Boolean = false,
	/** 0 when it came with the system, null when that is not known. */
	val installed: Long? = 0,
	val role: Role? = null,
	val sound: Sound = Sound.NONE,
	/** Turned off by the user or the system: it does not run, and is hidden until the user asks for it. */
	val disabled: Boolean = false,
) {
	val appId get() = uid % PER_USER
	/** The core of the system also sets the clock, without which the proxy cannot connect. */
	val core get() = appId == SYSTEM_UID
	val shared get() = members.size > 1
	/** The member that runs in [process], if there is only one. "name:part" belongs to "name". */
	fun member(process: String) = members.singleOrNull { it.process == process.substringBefore(':') }

	val keys get() = members.map { "${it.packageName}@${uid / PER_USER}" }
}

/** How a name is typed without its characters: every syllable, and only their initials. */
data class Sound(val full: String, val initials: String) {
	companion object {
		val NONE = Sound("", "")

		fun of(latin: String): Sound {
			val syllables = latin.lowercase().split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }
			return Sound(syllables.joinToString(""), syllables.joinToString("") { it.take(1) })
		}
	}
}
