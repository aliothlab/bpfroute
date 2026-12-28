// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import android.app.Application
import android.content.Context
import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.core.Shell
import io.github.aliothlab.approuting.data.Catalog
import io.github.aliothlab.approuting.data.Packages
import io.github.aliothlab.approuting.data.Store
import io.github.aliothlab.approuting.data.Su
import io.github.aliothlab.approuting.ui.Icons
import kotlinx.coroutines.MainScope

open class App : Application() {
	private val catalog by lazy { catalog() }
	val store by lazy { Store(this, Module(shell()), MainScope(), catalog) }
	val icons by lazy { Icons(catalog) }

	protected open fun shell(): Shell = Su()

	protected open fun catalog(): Catalog = Packages(this)

	override fun onTrimMemory(level: Int) {
		super.onTrimMemory(level)
		if (level >= TRIM_MEMORY_BACKGROUND) icons.clear()
	}
}

val Context.app get() = applicationContext as App
