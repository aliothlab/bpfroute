// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.data

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo

/**
 * On phones sold in China the user decides which apps may see the others. Android itself does not
 * have this permission: https://dev.mi.com/xiaomihyperos/documentation/detail?pId=1619
 */
object AppList {
	const val PERMISSION = "com.android.permission.GET_INSTALLED_APPS"

	/** False also where nobody has to be asked. */
	fun denied(context: Context): Boolean {
		val info = try {
			context.packageManager.getPermissionInfo(PERMISSION, 0)
		} catch (_: PackageManager.NameNotFoundException) {
			return false
		}
		return (info.packageName == XIAOMI || info.protection == PermissionInfo.PROTECTION_DANGEROUS) &&
			context.checkSelfPermission(PERMISSION) != PackageManager.PERMISSION_GRANTED
	}

	private const val XIAOMI = "com.lbe.security.miui"
}
