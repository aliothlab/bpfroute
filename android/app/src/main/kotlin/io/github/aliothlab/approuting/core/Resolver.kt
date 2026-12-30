// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.core

import androidx.annotation.StringRes
import io.github.aliothlab.approuting.R
import java.io.Serializable

/**
 * Resolves a name: [address] is an IP address, tls:// or https://. If it contains a host name, [bootstrap] resolves it.
 * The DNS of the network is used if either is null.
 */
data class Resolver(val address: String, val bootstrap: String? = null) : Serializable

/** How the address of a [Resolver] is specified. Same order as in the engine. */
enum class Kind { WRONG, ADDRESS, NAME }

/** Default resolver used through the proxy. */
const val REMOTE_DNS = "1.1.1.1"

/** Error messages. %1$s is the resolver. */
enum class Cause(@param:StringRes val text: Int?) {
	UNREACHABLE(R.string.dns_err_unreachable),
	SILENT(R.string.dns_err_silent),
	TLS(R.string.dns_err_tls),
	CERTIFICATE(R.string.dns_err_certificate),
	CERTIFICATE_NAME(R.string.dns_err_certificate_name),
	CERTIFICATE_EXPIRED(R.string.dns_err_certificate_expired),
	CERTIFICATE_EARLY(R.string.dns_err_certificate_early),
	HTTP(R.string.dns_err_http),
	REFUSED(R.string.dns_err_refused),
	MALFORMED(R.string.dns_err_malformed),
	NO_NAME(R.string.dns_err_no_name),
	NO_ADDRESS(R.string.dns_err_no_address),
	/** Not a DNS error: the server is in the local network, and this app does not have the permission to access it. */
	LOCAL(null),
	/** No reason was provided. */
	UNRESOLVED(null)
}

/** Why a name could not be resolved, or [LOCAL]. With [bootstrap], the name is that of the resolver. */
data class Reason(val cause: Cause, val bootstrap: Boolean) {
	/** The resolver that was used. Null is the DNS of the network. */
	fun asked(dns: Resolver?) = if (bootstrap) dns?.bootstrap else dns?.address

	companion object {
		private const val BOOTSTRAP = "bootstrap."
		val LOCAL = Reason(Cause.LOCAL, false)

		/** The values are defined in interface.md. */
		fun of(word: String?) = word?.let { Reason(word<Cause>(it.removePrefix(BOOTSTRAP).replace('-', '_')) ?: Cause.UNRESOLVED, it.startsWith(BOOTSTRAP)) }
	}
}

/**
 * An error message: [title], and if a name could not be resolved, [cause], with the resolver [who], which is null for
 * the DNS of the network.
 */
data class Failure(@param:StringRes val title: Int, @param:StringRes val cause: Int? = null, val who: String? = null) {
	companion object {
		fun of(reason: Reason?, dns: Resolver?) =
			Failure(if (reason?.bootstrap == true) R.string.server_err_bootstrap else R.string.server_err_resolve, reason?.cause?.text, reason?.asked(dns))
	}
}
