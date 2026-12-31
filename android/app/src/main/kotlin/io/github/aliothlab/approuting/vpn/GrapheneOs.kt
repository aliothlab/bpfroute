// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.provider.Settings

/**
 * GrapheneOS has no public API for this. A package of its system apps that is signed with the key of the system cannot
 * belong to an installed app.
 */
val PackageManager.isGrapheneOs get() = checkSignatures("android", "app.grapheneos.networklocation") == PackageManager.SIGNATURE_MATCH

/**
 * UIDs of the visible apps that may bypass a VPN. While the system blocks connections without VPN, it still sends their
 * DNS queries. Same conditions as in `getPermissionForUserLocked()` in `NetworkController.cpp` and
 * `hasRestrictedNetworkPermission()` in `PermissionMonitor.java`.
 */
fun privileged(context: Context): Set<Int> {
	val packages = context.packageManager.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
	val listed = Settings.Global.getString(context.contentResolver, LISTED).orEmpty().split(';')
	return packages.filter { it.isPrivileged }.mapNotNull { it.applicationInfo?.uid }.toSet() + listed.mapNotNull(String::toIntOrNull)
}

private val PackageInfo.isPrivileged: Boolean
	get() {
		val app = applicationInfo ?: return false
		// The system only exempts old apps of the vendor, but apps cannot distinguish them from other preinstalled apps.
		val old = app.flags and ApplicationInfo.FLAG_SYSTEM != 0 && app.targetSdkVersion < Build.VERSION_CODES.Q
		return app.uid < Process.FIRST_APPLICATION_UID || old || PERMISSIONS.any(::holds)
	}

private fun PackageInfo.holds(permission: String): Boolean {
	val i = requestedPermissions?.indexOf(permission) ?: return false
	return i >= 0 && requestedPermissionsFlags!![i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
}

/** Only granted to preinstalled apps. */
private val PERMISSIONS = arrayOf(
	"android.permission.CONNECTIVITY_USE_RESTRICTED_NETWORKS", "android.permission.NETWORK_STACK",
	"android.permission.MAINLINE_NETWORK_STACK",
)

/** `ConnectivitySettingsManager.UIDS_ALLOWED_ON_RESTRICTED_NETWORKS`. */
private const val LISTED = "uids_allowed_on_restricted_networks"
