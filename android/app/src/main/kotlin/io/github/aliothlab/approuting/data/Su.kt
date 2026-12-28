// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.data

import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.core.Shell
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.channels.trySendBlocking
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.runInterruptible

/** Runs the module's program through su. Data only ever travels on standard input. */
class Su(private val command: List<String> = listOf("su", "-c", PROGRAM)) : Shell {
	private fun start(args: String) =
		ProcessBuilder(command.dropLast(1) + "${command.last()} $args").redirectError(File("/dev/null")).start()

	override suspend fun run(args: String, input: String): Pair<List<String>, Int> = runInterruptible(Dispatchers.IO) {
		try {
			val p = start(args)
			// The command may fail before it has read everything.
			try {
				p.outputStream.use { it.write(input.toByteArray()) }
			} catch (_: IOException) {
			}
			val out = p.inputStream.bufferedReader().readLines()
			out to p.waitFor()
		} catch (_: IOException) {
			emptyList<String>() to Module.NO_ROOT
		}
	}

	override fun follow(args: String): Flow<String> = callbackFlow {
		val p = try {
			start(args)
		} catch (_: IOException) {
			close()
			return@callbackFlow
		}
		Thread {
			try {
				p.inputStream.bufferedReader().forEachLine { trySendBlocking(it) }
			} catch (_: IOException) {
			}
			close()
		}.start()
		// The command runs as root, so it cannot be killed from here: it ends when its input does.
		awaitClose { p.outputStream.close() }
	}

	private companion object {
		const val PROGRAM = "/data/adb/modules/bpfroute/bin/bpfroute"
	}
}
