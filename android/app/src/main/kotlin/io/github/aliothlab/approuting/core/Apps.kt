// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import android.icu.text.Collator
import java.util.Locale

enum class Sort { ROUTE, NAME, INSTALLED }

/** Which apps are displayed. */
enum class Filter { MINE, SYSTEM, DISABLED, ALL }

/** The default order of [by] is: apps with their own route first, A to Z, or newest first. [reversed] inverts it. */
data class Order(val by: Sort = Sort.ROUTE, val reversed: Boolean = false) {
	/** Newest first means that dates are descending. */
	val ascending get() = reversed == (by == Sort.INSTALLED)
}

/** [set]: the app has its own route. In this case, system apps are also included in [Filter.MINE]. */
fun App.passes(filter: Filter, set: Boolean) = when (filter) {
	Filter.MINE -> !disabled && (!preinstalled || set)
	Filter.SYSTEM -> preinstalled
	Filter.DISABLED -> disabled
	Filter.ALL -> true
}

private fun String.plain() = lowercase().filterNot(Char::isWhitespace)

/** Null if nothing matches. Otherwise the name to display, which is that of a member if only the member matches. */
fun App.match(query: String): String? {
	val q = query.plain()
	fun hit(vararg text: String) = text.any { it.plain().contains(q) }
	return when {
		hit(label, sound.full, sound.initials, members.first().packageName) -> label
		else -> members.find { hit(it.label, it.packageName) }?.label
	}
}

/** Apps that compare equal are sorted by name, regardless of [Order.reversed]. */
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

/** Components required for the clock, calls, messages or Wi-Fi sign-in that would go offline. */
fun List<App>.critical(from: Routes, to: Routes) =
	filter { (it.core || it.role != null) && !from.effective(it).denies && to.effective(it).denies }
