// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import android.app.Application
import android.content.Context
import io.github.aliothlab.approuting.core.Backend
import io.github.aliothlab.approuting.core.Kind
import io.github.aliothlab.approuting.core.Mode
import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.data.Catalog
import io.github.aliothlab.approuting.data.Packages
import io.github.aliothlab.approuting.data.Store
import io.github.aliothlab.approuting.data.Su
import io.github.aliothlab.approuting.ui.Icons
import io.github.aliothlab.approuting.vpn.Native
import io.github.aliothlab.approuting.vpn.SealedFile
import io.github.aliothlab.approuting.vpn.Vpn
import java.io.File
import kotlinx.coroutines.MainScope

open class App : Application() {
	private val catalog by lazy { catalog() }
	val scope = MainScope()
	val vpn by lazy { Vpn(this, lazy { Native }, SealedFile(this), scope) }
	val store by lazy { Store(this, backends(), scope, catalog, ::kind) }
	val icons by lazy { Icons(catalog) }

	protected open fun backends(): Map<Mode, Backend> = mapOf(Mode.VPN to vpn, Mode.BPF to Module(Su({ assets.open("module.zip") }, noBackupFilesDir), File(noBackupFilesDir, "server.key")))

	/** How the address of a resolver is written. Does without the VPN. */
	open fun kind(text: String) = Kind.entries[Native.resolver(text)]

	protected open fun catalog(): Catalog = Packages(this)

	override fun onTrimMemory(level: Int) {
		super.onTrimMemory(level)
		if (level >= TRIM_MEMORY_BACKGROUND) icons.clear()
	}
}

val Context.app get() = applicationContext as App
