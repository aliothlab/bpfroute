// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.content.SharedPreferences
import android.content.pm.PackageManager
import androidx.core.content.edit
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.PER_USER
import java.io.File

/** An app's uid, and whether the system shows the app to this one. */
data class Place(val uid: Int, val seen: Boolean = true)

/**
 * The apps, also those that the system does not show to this one: because the user has not allowed
 * it, or hides them. A route is still theirs. What is kept of them comes from the module, and from
 * when they could be seen.
 */
class Known(private val pm: PackageManager, private val prefs: SharedPreferences, private val user: Int) {
	private var kept = prefs.getString(KNOWN, null).orEmpty().lineSequence().map { it.split(' ', limit = 3) }.filter { it.size == 3 }
		.associate { (uid, name, path) -> name to Installed(name, uid.toInt(), path.ifEmpty { null }) }
		set(value) {
			if (value == field) return
			field = value
			prefs.edit { putString(KNOWN, value.values.joinToString("\n") { "${it.uid} ${it.packageName} ${it.path.orEmpty()}" }) }
		}

	/** Begins anew with [all], which misses nothing. */
	@Synchronized
	fun learn(all: List<Installed>) {
		val seen = visible().mapTo(HashSet()) { it.packageName }
		kept = all.filter { it.uid / PER_USER == user && it.packageName !in seen }.associateBy { it.packageName }
	}

	/** Where an app with a route is. Null when it is not installed, as far as is known. */
	@Synchronized
	fun find(name: String): Place? {
		try {
			val app = pm.getApplicationInfo(name, PackageManager.ApplicationInfoFlags.of(0))
			kept += name to Installed(name, app.uid, app.sourceDir)
			return Place(app.uid)
		} catch (_: PackageManager.NameNotFoundException) {
			val uid = kept[name]?.uid ?: return null
			if (!taken(uid, name)) return Place(uid, seen = false)
			kept -= name
			return null
		}
	}

	/** What the system tells of an app with a route: where it is now, or null when it was uninstalled. */
	@Synchronized
	fun moved(name: String, uid: Int?) {
		if (uid == null) kept -= name else if (kept[name]?.uid != uid) kept += name to Installed(name, uid, null)
	}

	/** Without those whose code is no longer where it was: they are updated, or gone. */
	@Synchronized
	fun all(): List<Installed> {
		val all = visible()
		val seen = all.mapTo(HashSet()) { it.packageName }
		return all + kept.values.filter { it.packageName !in seen && it.path != null && File(it.path).exists() && !taken(it.uid, it.packageName) }
	}

	private fun visible() = pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0)).map { Installed(it.packageName, it.uid, it.sourceDir) }

	/** Whether the uid has gone to another app. One that is shared is "name:uid". */
	private fun taken(uid: Int, name: String) = pm.getNameForUid(uid)?.let { it != name && ':' !in it } == true

	private companion object {
		const val KNOWN = "known"
	}
}
