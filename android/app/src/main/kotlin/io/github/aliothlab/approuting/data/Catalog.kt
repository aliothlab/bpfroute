// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.data

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.LauncherApps
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.icu.text.Transliterator
import android.net.ConnectivityManager
import android.os.Process
import android.os.UserHandle
import android.os.UserManager
import io.github.aliothlab.approuting.R
import io.github.aliothlab.approuting.core.App
import io.github.aliothlab.approuting.core.FIRST_APP
import io.github.aliothlab.approuting.core.Member
import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.PER_USER
import io.github.aliothlab.approuting.core.Role
import io.github.aliothlab.approuting.core.SYSTEM_UID
import io.github.aliothlab.approuting.core.Sound

/** The apps that may use the network, one per uid. */
interface Catalog {
	/** True when apps were installed, updated or removed since the last call. */
	fun changed(): Boolean

	/** [all] has the packages that may use the network, also those that this app cannot see. */
	fun load(all: List<Installed>): List<App>

	fun icon(app: App): Drawable
}

class Packages(private val context: Context) : Catalog {
	private val pm = context.packageManager
	private val latin by lazy { Transliterator.getInstance("Han-Latin/Names; Latin-ASCII") }
	private var sequence = 0

	override fun changed(): Boolean {
		val changes = pm.getChangedPackages(sequence) ?: return false
		sequence = changes.sequenceNumber
		return true
	}

	/** What [all] has and the system does not show to this app, read from the packages themselves. */
	private var hidden = emptyMap<String, ApplicationInfo>()

	override fun load(all: List<Installed>): List<App> {
		// Its own connections are those to the server.
		val seen = pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0)).filter { it.packageName != context.packageName }
		val names = seen.mapTo(HashSet()) { it.packageName }
		hidden = all.filter { it.packageName !in names && it.packageName != context.packageName }.associate { it.packageName to read(it) }
		val groups = (seen + hidden.values).groupBy { it.uid }.filterValues { group ->
			group.any { it.packageName in hidden || pm.checkPermission(Manifest.permission.INTERNET, it.packageName) == PackageManager.PERMISSION_GRANTED }
		}
		val launchable = pm.queryIntentActivities(LAUNCHER, PackageManager.ResolveInfoFlags.of(0))
			.mapTo(HashSet()) { it.activityInfo.packageName }
		val roles = roles()
		return groups.map { (uid, all) -> app(uid, all, launchable, roles[uid]) } + clones(groups.keys)
	}

	private fun read(app: Installed): ApplicationInfo {
		val info = app.path?.let { pm.getPackageArchiveInfo(it, NO_FLAGS)?.applicationInfo } ?: ApplicationInfo().apply { packageName = app.packageName }
		return info.apply {
			uid = app.uid
			sourceDir = app.path
			publicSourceDir = app.path
			if (app.path?.startsWith("/data/") == false) flags = flags or ApplicationInfo.FLAG_SYSTEM
		}
	}

	private fun app(uid: Int, all: List<ApplicationInfo>, launchable: Set<String>, role: Role?): App {
		val named = if (uid % PER_USER == SYSTEM_UID || all.size == 1) all else all.sortedByDescending(::weight)
		val members = named.sortedBy { it.packageName !in launchable }.sortedBy { !it.enabled }.map { Member(it.packageName, it.loadLabel(pm).toString(), it.processName ?: it.packageName) }
		val label = when {
			uid % PER_USER == SYSTEM_UID -> context.getString(R.string.uid_system)
			role == Role.PORTAL -> context.getString(R.string.uid_portal)
			uid % PER_USER < FIRST_APP || all.size == 1 -> members.first().label
			role == Role.PHONE -> context.getString(R.string.uid_phone)
			role == Role.NETWORK -> context.getString(R.string.uid_network)
			else -> members.first().label
		}
		return App(
			uid = uid,
			label = label,
			members = members,
			preinstalled = uid % PER_USER < FIRST_APP || all.all { it.flags and ApplicationInfo.FLAG_SYSTEM != 0 && it.packageName !in launchable },
			disabled = all.none { it.enabled },
			// An app of the system image keeps the date of its file there, however new its update is.
			installed = all.filter { it.flags and ApplicationInfo.FLAG_SYSTEM == 0 }.let { added ->
				if (added.isEmpty()) 0 else added.filter { it.packageName !in hidden }.minOfOrNull { pm.getPackageInfo(it.packageName, NO_FLAGS).firstInstallTime }
			},
			role = role,
			sound = sound(label),
		)
	}

	/** Apps of the profiles that belong to this user. Only those with an icon can be seen from here. */
	private fun clones(online: Set<Int>): List<App> {
		val launcher = context.getSystemService(LauncherApps::class.java)
		return context.getSystemService(UserManager::class.java).userProfiles.filter { it != Process.myUserHandle() }
			.flatMap { user -> launcher.getActivityList(null, user) }
			.distinctBy { it.applicationInfo.uid }
			.filter { it.applicationInfo.uid % PER_USER in online }
			.map {
				val uid = it.applicationInfo.uid
				val label = if (uid % PER_USER == SYSTEM_UID) context.getString(R.string.uid_system) else it.label.toString()
				App(
					uid = uid, label = label, members = listOf(Member(it.componentName.packageName, it.label.toString())),
					preinstalled = uid % PER_USER < FIRST_APP, clone = true, installed = it.firstInstallTime, sound = sound(label),
				)
			}
	}

	/** The member that asks for the most permissions does the most, and gives a group its name. */
	private fun weight(app: ApplicationInfo) =
		if (app.packageName in hidden) 0 else pm.getPackageInfo(app.packageName, PERMISSIONS).requestedPermissions?.size ?: 0

	/** Found by the job they do in the system, not by name: every manufacturer names them differently. */
	private fun roles(): Map<Int, Role> = buildMap {
		fun services(action: String, role: Role) =
			pm.queryIntentServices(Intent(action), SYSTEM_ONLY).forEach { put(it.serviceInfo.applicationInfo.uid, role) }
		pm.queryIntentActivities(Intent(ConnectivityManager.ACTION_CAPTIVE_PORTAL_SIGN_IN), SYSTEM_ONLY)
			.forEach { put(it.activityInfo.applicationInfo.uid, Role.PORTAL) }
		services("android.telephony.data.DataService", Role.NETWORK)
		services("android.telephony.NetworkService", Role.NETWORK)
		services("android.telephony.ims.ImsService", Role.PHONE)
		put(Process.PHONE_UID, Role.PHONE)
	}

	private fun sound(label: String) = if (label.any { it.code >= 0x2E80 }) Sound.of(latin.transliterate(label)) else Sound.NONE

	override fun icon(app: App): Drawable = app.members.first().packageName.let { name -> hidden[name]?.let(pm::getApplicationIcon) ?: pm.getApplicationIcon(name) }

	private companion object {
		val LAUNCHER: Intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
		val NO_FLAGS: PackageManager.PackageInfoFlags = PackageManager.PackageInfoFlags.of(0)
		val PERMISSIONS: PackageManager.PackageInfoFlags = PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
		val SYSTEM_ONLY: PackageManager.ResolveInfoFlags = PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_SYSTEM_ONLY.toLong())
	}
}
