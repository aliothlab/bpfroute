// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.snap
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext

@Composable
fun Theme(content: @Composable () -> Unit) {
	val context = LocalContext.current
	val now = LocalConfiguration.current
	var before by remember { mutableStateOf(now) }
	LaunchedEffect(now) {
		withFrameNanos {}
		before = now
	}
	MaterialExpressiveTheme(
		colorScheme = if (isSystemInDarkTheme()) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context),
		motionScheme = if (before == now) MotionScheme.expressive() else Still,
		content = content,
	)
}

/** Colors change immediately when the theme is switched. Animated rows and buttons would lag behind the page. */
private object Still : MotionScheme {
	override fun <T> defaultSpatialSpec(): FiniteAnimationSpec<T> = snap()
	override fun <T> fastSpatialSpec(): FiniteAnimationSpec<T> = snap()
	override fun <T> slowSpatialSpec(): FiniteAnimationSpec<T> = snap()
	override fun <T> defaultEffectsSpec(): FiniteAnimationSpec<T> = snap()
	override fun <T> fastEffectsSpec(): FiniteAnimationSpec<T> = snap()
	override fun <T> slowEffectsSpec(): FiniteAnimationSpec<T> = snap()
}
