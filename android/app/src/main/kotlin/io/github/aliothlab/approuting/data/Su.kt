// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.data

import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.core.Shell
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.Properties
import java.util.zip.ZipInputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.channels.trySendBlocking
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext

/**
 * Runs the programs of the module and of KernelSU with su. Data is only passed on standard input. [module] is the
 * package of the module, which is written to [dir] for the installation.
 */
class Su(
	private val module: () -> InputStream,
	private val dir: File,
	private val su: List<String> = listOf("su", "-c"),
	private val adb: String = "/data/adb",
) : Shell {
	private fun start(command: String) = ProcessBuilder(su + command).redirectError(File("/dev/null")).start()

	private fun program(args: String) = "$adb/modules/$ID/bin/bpfroute $args"

	private suspend fun root(command: String, input: String = ""): Pair<List<String>, Int> = runInterruptible(Dispatchers.IO) {
		try {
			val p = start(command)
			// The command may exit before it has read all input.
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

	override suspend fun run(args: String, input: String) = root(program(args), input)

	override fun follow(args: String): Flow<String> = callbackFlow {
		val p = try {
			start(program(args))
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
		// The process runs as root and cannot be killed by the app. It exits when its input is closed.
		awaitClose { p.outputStream.close() }
	}

	override suspend fun packed(): String = withContext(Dispatchers.IO) {
		ZipInputStream(module().buffered()).use { zip ->
			check(generateSequence(zip::getNextEntry).any { it.name == "module.prop" })
			Properties().apply { load(zip.reader()) }.getProperty("version")
		}
	}

	override suspend fun install(): Pair<List<String>, Int> {
		val file = File(dir, "module.zip")
		try {
			withContext(Dispatchers.IO) { module().use { from -> file.outputStream().use(from::copyTo) } }
		} catch (_: IOException) {
			file.delete()
			return emptyList<String>() to 1
		}
		return root(
			"""
			# Installations are exclusive, even after this app was restarted.
			exec 9< $adb && flock 9
			# Capture the output, so that KernelSU can continue if this app is terminated.
			said=$($adb/ksud module install $file 2>&1)
			code=$?
			rm -f $file
			# KernelSU would activate an incomplete module during the next boot.
			[ ${'$'}code = 0 ] || rm -rf $adb/modules_update/$ID
			echo "${'$'}said"
			exit ${'$'}code
			""".trimIndent(),
		).also { file.delete() }
	}

	override suspend fun present() = root("[ -e $adb/modules/$ID ]").second == 0

	override suspend fun restore() = root("$adb/ksud module undo-uninstall $ID && $adb/ksud module enable $ID").second

	/** Same as in the KernelSU app. */
	override suspend fun restart() = root("svc power reboot").second

	private companion object {
		const val ID = "bpfroute"
	}
}
