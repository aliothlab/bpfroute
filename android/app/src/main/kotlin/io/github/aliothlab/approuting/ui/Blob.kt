// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.MotionDurationScale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.unit.dp
import androidx.compose.ui.util.lerp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.sin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

private const val POINTS = 144
private const val TURN = 2 * PI.toFloat()

/**
 * Shapes are stored as distances from the center to the edge in [POINTS] directions, so that they can be interpolated
 * in animations. Based on the shape library of Material, whose implementation is still experimental.
 */
object Shapes {
	/** A wave between two distances with [count] crests, one of them at the top. */
	private fun waves(count: Int, low: Float, high: Float = 1f, top: Float = -TURN / 4) = FloatArray(POINTS) { i ->
		(low + high) / 2 + (high - low) / 2 * cos(count * (i * TURN / POINTS - top))
	}

	private fun ellipse(ratio: Float) = FloatArray(POINTS) { i ->
		val a = i * TURN / POINTS + TURN / 8
		ratio / hypot(ratio * cos(a), sin(a))
	}

	val circle = FloatArray(POINTS) { 1f }
	val burst = waves(10, .79f)
	val cookie4 = waves(4, .88f, 1.15f, TURN / 8)
	val cookie6 = waves(6, .9f)
	val cookie9 = waves(9, .9f, 1.02f)
	val cookie12 = waves(12, .91f)

	/** Same order as in the loading indicator of Material. */
	val loop = listOf(burst, cookie9, waves(5, .85f, 1.05f), ellipse(.75f), waves(8, .85f), cookie4, ellipse(.64f))
}

/** An animated shape: rotation, scale, and transitions to other shapes. */
class Blob(shape: FloatArray, scale: Float = 1f) {
	private var radii by mutableStateOf(shape)
	var rotation by mutableFloatStateOf(0f)
		private set
	private var scale by mutableFloatStateOf(scale)
	private val path = Path()

	fun set(shape: FloatArray, scale: Float) {
		radii = shape
		this.scale = scale
	}

	suspend fun to(shape: FloatArray, spec: FiniteAnimationSpec<Float>, rotation: Float = this.rotation, scale: Float = 1f) {
		val r = radii
		val turn = this.rotation
		val size = this.scale
		Animatable(0f).animateTo(1f, spec) {
			radii = FloatArray(POINTS) { lerp(r[it], shape[it], value) }
			this@Blob.rotation = lerp(turn, rotation, value)
			this@Blob.scale = lerp(size, scale, value)
		}
	}

	/** Runs through the shapes until cancelled. */
	suspend fun loop(spec: FiniteAnimationSpec<Float>): Unit = coroutineScope {
		if (currentCoroutineContext()[MotionDurationScale]?.scaleFactor == 0f) return@coroutineScope
		var i = 0
		while (isActive) {
			val job = launch { to(Shapes.loop[i++ % Shapes.loop.size], spec, rotation + TURN / 4 + .87f) }
			delay(650)
			job.cancel()
		}
	}

	fun draw(scope: DrawScope, color: Color, radius: Float, extraRotation: Float = 0f) = with(scope) {
		fun point(i: Int): Offset {
			val a = (i % POINTS) * TURN / POINTS + rotation + extraRotation
			val r = radii[i % POINTS] * radius * scale
			return Offset(center.x + cos(a) * r, center.y + sin(a) * r)
		}
		path.rewind()
		var here = point(0)
		((point(POINTS - 1) + here) / 2f).let { path.moveTo(it.x, it.y) }
		for (i in 0..<POINTS) {
			val next = point(i + 1)
			val middle = (here + next) / 2f
			path.quadraticTo(here.x, here.y, middle.x, middle.y)
			here = next
		}
		path.close()
		drawPath(path, color)
	}
}

/** Loading indicator. */
@Composable
fun Waiting(modifier: Modifier = Modifier) {
	val blob = remember { Blob(Shapes.burst) }
	val spec = MaterialTheme.motionScheme.slowSpatialSpec<Float>()
	val color = LocalContentColor.current
	LaunchedEffect(Unit) { blob.loop(spec) }
	Canvas(modifier.size(18.dp)) { blob.draw(this, color, size.minDimension / 2) }
}
