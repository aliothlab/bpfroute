// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.content.pm.PackageManager

/**
 * GrapheneOS has no public API for this. A package of its system apps that is signed with the key of the system cannot
 * belong to an installed app.
 */
val PackageManager.isGrapheneOs get() = checkSignatures("android", "app.grapheneos.networklocation") == PackageManager.SIGNATURE_MATCH
