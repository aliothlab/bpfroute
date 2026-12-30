// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import android.app.ActivityManager
import android.content.res.Configuration
import android.os.Bundle
import android.os.SystemClock
import android.view.View
import android.view.ViewTreeObserver
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import io.github.aliothlab.approuting.ui.Root
import io.github.aliothlab.approuting.ui.rememberUi

class MainActivity : ComponentActivity() {
	override fun onCreate(savedInstanceState: Bundle?) {
		enableEdgeToEdge()
		super.onCreate(savedInstanceState)
		// The routes of apps are private.
		setRecentsScreenshotEnabled(false)
		// The server key should not be saved by password managers.
		window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
		setContent { Root(rememberUi(app.store), app.icons) }
		waitForModule()
	}

	/** The page updates itself. The window and the entry in the recent apps only use the initial colors. */
	override fun onConfigurationChanged(newConfig: Configuration) {
		super.onConfigurationChanged(newConfig)
		window.setBackgroundDrawableResource(R.color.page)
		setTaskDescription(ActivityManager.TaskDescription.Builder().setBackgroundColor(getColor(R.color.page)).build())
	}

	/** Keeps the splash screen until the state is known, so that no wrong state is displayed. */
	private fun waitForModule() {
		val content = findViewById<View>(android.R.id.content)
		val start = SystemClock.uptimeMillis()
		content.viewTreeObserver.addOnPreDrawListener(
			object : ViewTreeObserver.OnPreDrawListener {
				override fun onPreDraw(): Boolean {
					if (!app.store.ready && SystemClock.uptimeMillis() - start < PATIENCE) {
						content.postInvalidateOnAnimation()
						return false
					}
					content.viewTreeObserver.removeOnPreDrawListener(this)
					return true
				}
			},
		)
	}

	private companion object {
		const val PATIENCE = 2_000L
	}
}
