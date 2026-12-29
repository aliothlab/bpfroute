// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import android.app.PendingIntent
import android.content.Intent
import android.service.quicksettings.Tile as QsTile
import android.service.quicksettings.TileService
import androidx.compose.runtime.snapshotFlow
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.launch

/** The Quick Settings tile. Asks for the state once each time the panel is opened. */
class Tile : TileService() {
	private val scope = MainScope()
	private var showing: Job? = null

	override fun onTileAdded() = app.store.tileAdded(true)

	override fun onTileRemoved() = app.store.tileAdded(false)

	override fun onStartListening() {
		showing = scope.launch {
			if (app.store.chosen) app.store.sync()
			snapshotFlow { app.store.home to app.store.running }.collect { (home, running) ->
				qsTile?.apply {
					state = if (running) QsTile.STATE_ACTIVE else QsTile.STATE_INACTIVE
					subtitle = getString(home.title)
					updateTile()
				}
			}
		}
	}

	override fun onStopListening() {
		showing?.cancel()
	}

	override fun onClick() = if (isLocked) unlockAndRun(::toggle) else toggle()

	private fun toggle() {
		val store = app.store
		if (store.step == null && store.problem == null && (store.running || store.consent() == null)) return store.switch(!store.running)
		startActivityAndCollapse(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
	}
}
