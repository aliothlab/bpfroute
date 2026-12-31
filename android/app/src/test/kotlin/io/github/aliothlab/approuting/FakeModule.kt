// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting

import io.github.aliothlab.approuting.core.Installed
import io.github.aliothlab.approuting.core.Module
import io.github.aliothlab.approuting.core.Shell
import java.io.File
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.selects.select
import org.json.JSONObject

/** Not used by tests without a key. */
val KEY_FILE = File("/nowhere")

/** Emulates the module, see interface.md. */
class FakeModule(var keyFile: File? = null) : Shell {
	val asked = mutableListOf<Pair<String, String>>()
	val state = MutableStateFlow(JSONObject("""{"t":"state","v":1,"version":"f4eca8b","module":"ok","run":"off","net":null,"server":null,"key":null,"since":null}"""))
	val troubles = MutableStateFlow(emptyList<String>())
	var default = "proxy"
	var routes = sortedMapOf<String, String>()
	var lan = emptyList<String>()
	var host: String? = null
	var port = 8443
	var dns: String? = null
	var bootstrap: String? = null
	var remoteDns = "1.1.1.1"
	var mine = true
	var exit = 0

	/** Version in the app. */
	var packed = "f4eca8b"

	/** Output of a failed installation. */
	var installer = emptyList<String>()

	/** Installs the module. Returns false on failure. */
	var installs: () -> Boolean = {
		exit = 0
		set("version" to packed, "module" to "ok")
		true
	}
	var present = false

	/** An installation continues until this is completed. */
	var installed = CompletableDeferred(Unit)

	/** Interrupts a pending `app start`. */
	private var stopped = CompletableDeferred<Unit>()

	/** `app start` waits for this. */
	var connected = CompletableDeferred(Unit)

	/** Errors returned by commands: code, or code and reason. */
	val errors = mutableMapOf<String, String>()
	var options = mapOf<String, Boolean?>("network-check" to true)
	var rules = listOf("""{"t":"rules","gen":7}""")
	var flows = listOf(HELLO, NOW)
	var packages = emptyList<Installed>()

	/** The state of the network is only known while the module is running. */
	fun set(vararg fields: Pair<String, Any?>) {
		state.value = JSONObject("${state.value}").apply {
			for ((k, v) in fields) {
				if (k == "run") put("net", if (v == "off") JSONObject.NULL else true)
				put(k, v ?: JSONObject.NULL)
			}
		}
	}

	fun server(host: String, key: String = KEY) {
		this.host = host
		keyFile?.writeText(key)
		set("key" to "ok")
	}

	override suspend fun run(args: String, input: String): Pair<List<String>, Int> {
		asked += args to input
		if (exit != 0) return emptyList<String>() to exit
		errors[args]?.split(' ')?.let { return listOf("""{"t":"error","code":"${it[0]}","message":"","reason":${quoted(it.getOrNull(1))}}""") to 1 }
		val words = input.lines().map { it.split(' ', limit = 2) }.filter { it.size == 2 }
		return when (args) {
			"app state" -> listOf("${state.value}", said(troubles.value))
			"app routes" -> listOf("""{"t":"routes","default":"$default","apps":[${routes.entries.joinToString { """{"app":"${it.key}","route":"${it.value}"}""" }}],"lan":[${lan.joinToString { "\"$it\"" }}]}""")
			"app routes set" -> {
				check(input.endsWith("\nend\n"))
				default = words.first { it[0] == "default" }[1]
				routes = words.filter { it[0] != "default" && it[0] != "lan" }.associate { it[1] to it[0] }.toSortedMap()
				lan = words.filter { it[0] == "lan" }.map { it[1] }
				emptyList()
			}
			"app server" -> listOf("""{"t":"server","host":${host?.let { "\"$it\"" }},"port":$port,"method":"2022-blake3-aes-256-gcm","key":"${if (mine) "app" else "module"}","dns":${quoted(dns)},"dns-resolver":${quoted(bootstrap)}}""")
			"app server set" -> {
				val o = words.associate { it[0] to it[1] }
				port = o.getValue("port").toInt()
				dns = o["dns"]
				bootstrap = o["dns-resolver"]
				server(o.getValue("host"), o.getValue("key"))
				emptyList()
			}
			"app server adopt" -> emptyList<String>().also { mine = true }
			"app server test" -> listOf("""{"t":"test","ok":true,"ms":86}""")
			"app options" -> listOf("""{"t":"options","network-check":${options["network-check"]},"proxy-dns":"$remoteDns"}""")
			"app options set" -> emptyList<String>().also {
				check(input.endsWith("\nend\n"))
				val new = words.associate { it[0] to it[1] }
				new["proxy-dns"]?.let { remoteDns = it }
				options += (new - "proxy-dns").mapValues { it.value == "on" }
			}
			"app start" -> {
				val stop = CompletableDeferred<Unit>().also { stopped = it }
				val done = select {
					stop.onAwait { false }
					connected.onAwait { true }
				}
				if (!done) return listOf("""{"t":"error","code":"stopped","message":""}""") to 1
				set("run" to "on", "server" to "ok", "since" to 1)
				emptyList()
			}
			"app stop" -> emptyList<String>().also {
				stopped.complete(Unit)
				set("run" to "off", "since" to null)
			}
			"app rules" -> rules
			"app packages" -> listOf("""{"t":"packages","apps":[${packages.joinToString { """{"app":"${it.packageName}","uid":${it.uid},"path":${it.path?.let { p -> "\"$p\"" }}}""" }}]}""")
			"app flows clear" -> emptyList<String>().also { flows = listOf(HELLO, NOW) }
			else -> error(args)
		} to 0
	}

	override suspend fun packed() = packed

	override suspend fun install(): Pair<List<String>, Int> {
		asked += "install" to ""
		installed.await()
		return installer to if (exit != Module.NO_ROOT && installs()) 0 else 1
	}

	override suspend fun present() = present

	override suspend fun restore(): Int {
		asked += "restore" to ""
		set("module" to if (state.value.getString("run") == "down") "restart" else "ok")
		return 0
	}

	override suspend fun restart(): Int {
		asked += "restart" to ""
		return 0
	}

	override fun follow(args: String): Flow<String> = flow {
		asked += args to ""
		if (exit != 0) return@flow
		if (args == "app state --follow") combine(state, troubles) { now, all -> listOf("$now", said(all)) }.collect { emitAll(it.asFlow()) }
		for (line in flows) emit(line)
		awaitCancellation()
	}

	private fun quoted(text: String?) = text?.let { "\"$it\"" }

	private fun said(troubles: List<String>) = """{"t":"troubles","apps":[${troubles.joinToString()}]}"""

	companion object {
		fun trouble(uid: Int, count: Int, name: String?) = """{"uid":$uid,"since":1798460000,"count":$count,"name":${name?.let { "\"$it\"" }}}"""
		const val KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		const val HELLO = """{"t":"hello","v":1,"version":"f4eca8b","outs":{"0":{"name":"direct","type":"direct"},"1":{"name":"proxy","type":"shadowsocks"},"2":{"name":"reject","type":"reject"}}}"""
		const val NOW = """{"t":"now"}"""
	}
}
