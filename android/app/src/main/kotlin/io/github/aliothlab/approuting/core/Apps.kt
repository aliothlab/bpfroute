// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import android.icu.text.Collator
import java.util.Locale

enum class Sort { ROUTE, NAME, INSTALLED }

/** [reversed] turns round what [by] starts with: what has a route of its own, A, or the newest. */
data class Order(val by: Sort = Sort.ROUTE, val reversed: Boolean = false) {
	/** Dates go down when the newest comes first. */
	val ascending get() = reversed == (by == Sort.INSTALLED)
}

private fun String.plain() = lowercase().filterNot(Char::isWhitespace)

/**
 * Null when nothing matches; otherwise the name to show, which is that of a member when only the
 * member matches.
 */
fun App.match(query: String): String? {
	val q = query.plain()
	fun hit(vararg text: String) = text.any { it.plain().contains(q) }
	return when {
		hit(label, sound.full, sound.initials, members.first().packageName) -> label
		else -> members.find { hit(it.label, it.packageName) }?.label
	}
}

/** Apps that are alike stay in the order of their names, whichever way the rest goes. */
fun List<App>.sorted(order: Order, routes: Routes, locale: Locale): List<App> {
	val collator = Collator.getInstance(locale)
	val keys = associate { it.uid to collator.getCollationKey(it.label) }
	val name = compareBy<App> { keys.getValue(it.uid) }.thenBy { it.uid }
	val first = when (order.by) {
		Sort.ROUTE -> compareByDescending { routes.own(it)?.ordinal ?: -1 }
		Sort.NAME -> name
		Sort.INSTALLED -> compareByDescending(nullsFirst(), App::installed)
	}
	return sortedWith((if (order.reversed) first.reversed() else first).then(name))
}

/** What the clock, calls, messages or Wi-Fi sign-in need, and that would no longer be online. */
fun List<App>.critical(from: Routes, to: Routes) =
	filter { (it.core || it.role != null) && !from.effective(it).denies && to.effective(it).denies }
