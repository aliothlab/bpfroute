// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import java.io.Serializable
import java.net.URI
import java.util.Base64
import org.json.JSONException
import org.json.JSONObject

const val METHOD = "2022-blake3-aes-256-gcm"

/** A server as the user types it. [dns] is asked for the address of a [domain]: null is the DNS of the network. */
data class Server(val host: String = "", val port: String = "", val key: String = "", val dns: Resolver? = null) : Serializable {
	val complete get() = host.isNotBlank() && port.toIntOrNull() in 1..65535 && key.isNotBlank() && !(domain && dns != null && (dns.address.isBlank() || dns.bootstrap?.isBlank() == true))
	val validKey get() = KEY.matches(key.trim())

	/** Looked up without the proxy, which cannot be there before. */
	val domain get() = host.trim().let { h -> ':' !in h && h.any(Char::isLetter) }

	/** The input of `app server set` and `app server test`. */
	fun text() = buildString {
		append("host $host\nport $port\n")
		dns?.let { append("dns ${it.address}\n") }
		dns?.bootstrap?.let { append("dns-resolver $it\n") }
		append("key $key\nend\n")
	}

	fun trimmed() = Server(host.trim(), port.trim(), key.trim(), if (domain) dns?.run { Resolver(address.trim(), bootstrap?.trim()) } else null)

	private companion object {
		val KEY = Regex("[A-Za-z0-9+/]{43}=")
	}
}

sealed interface Import {
	data class Ok(val server: Server) : Import
	data object None : Import
	data object Method : Import
	data object Plugin : Import
}

/** Reads an ss:// link (SIP002) or a shadowsocks configuration. */
fun importServer(text: String): Import {
	val t = text.trim()
	return when {
		t.startsWith("ss://") -> link(t)
		t.startsWith("{") -> config(t)
		else -> Import.None
	}
}

private fun link(text: String): Import {
	val uri = runCatching { URI(text.lineSequence().first().substringBefore('#')) }.getOrNull() ?: return Import.None
	val raw = uri.rawUserInfo ?: return Import.None
	val (method, key) = (raw.takeIf { ':' in it }?.let(::percent) ?: base64(raw) ?: return Import.None)
		.split(':', limit = 2).takeIf { it.size == 2 } ?: return Import.None
	val host = uri.host?.removeSurrounding("[", "]") ?: return Import.None
	return checked(method, uri.rawQuery.orEmpty().split('&').any { it.startsWith("plugin=") }, Server(host, "${uri.port}", key))
}

private fun percent(s: String) = java.net.URLDecoder.decode(s.replace("+", "%2B"), Charsets.UTF_8)

private fun base64(s: String) =
	runCatching { String(Base64.getUrlDecoder().decode(percent(s).trimEnd('=').replace('+', '-').replace('/', '_'))) }.getOrNull()

private fun config(text: String): Import {
	val root = try {
		JSONObject(text)
	} catch (_: JSONException) {
		return Import.None
	}
	val o = root.optJSONArray("servers")?.optJSONObject(0) ?: root
	val host = o.optString("server").ifEmpty { o.optString("address") }
	val port = o.optInt("server_port", o.optInt("port", -1))
	return checked(o.optString("method"), !o.text("plugin").isNullOrEmpty(), Server(host, "$port", o.optString("password")))
}

private fun checked(method: String, plugin: Boolean, server: Server) = when {
	!server.complete -> Import.None
	method != METHOD -> Import.Method
	plugin -> Import.Plugin
	else -> Import.Ok(server)
}
