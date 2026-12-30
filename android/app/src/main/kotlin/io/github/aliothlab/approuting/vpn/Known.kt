// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.content.SharedPreferences
import android.content.pm.PackageManager
import androidx.core.content.edit
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.PER_USER
import java.io.File

/** The UID of an app, and whether the app is visible to this one. */
data class Place(val uid: Int, val seen: Boolean = true)

/**
 * Known apps, including those that are not visible to this one because the permission was denied or the system hides
 * them. Their routes still have to be applied. Their data is provided by the module, or was saved while they were
 * visible.
 */
class Known(private val pm: PackageManager, private val prefs: SharedPreferences, private val user: Int) {
	private var kept = prefs.getString(KNOWN, null).orEmpty().lineSequence().map { it.split(' ', limit = 3) }.filter { it.size == 3 }
		.associate { (uid, name, path) -> name to Installed(name, uid.toInt(), path.ifEmpty { null }) }
		set(value) {
			if (value == field) return
			field = value
			prefs.edit { putString(KNOWN, value.values.joinToString("\n") { "${it.uid} ${it.packageName} ${it.path.orEmpty()}" }) }
		}

	/** Replaces all entries with [all], which is complete. */
	@Synchronized
	fun learn(all: List<Installed>) {
		val seen = visible().mapTo(HashSet()) { it.packageName }
		kept = all.filter { it.uid / PER_USER == user && it.packageName !in seen }.associateBy { it.packageName }
	}

	/** UID of an app with a route. Null if it is not installed or unknown. */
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

	/** Updates the entry of an app with a route after a broadcast: its current UID, or null if it was uninstalled. */
	@Synchronized
	fun moved(name: String, uid: Int?) {
		if (uid == null) kept -= name else if (kept[name]?.uid != uid) kept += name to Installed(name, uid, null)
	}

	/** Excludes apps whose files were moved, because they were updated or uninstalled. */
	@Synchronized
	fun all(): List<Installed> {
		val all = visible()
		val seen = all.mapTo(HashSet()) { it.packageName }
		return all + kept.values.filter { it.packageName !in seen && it.path != null && File(it.path).exists() && !taken(it.uid, it.packageName) }
	}

	private fun visible() = pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0)).map { Installed(it.packageName, it.uid, it.sourceDir) }

	/** Whether the UID now belongs to another app. The name of a shared UID is "name:uid". */
	private fun taken(uid: Int, name: String) = pm.getNameForUid(uid)?.let { it != name && ':' !in it } == true

	private companion object {
		const val KNOWN = "known"
	}
}
