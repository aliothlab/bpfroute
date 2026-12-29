// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.vpn

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Keeps the server's key. May take a while. */
interface Vault {
	/** Null when there is none, or none that can be read. */
	fun read(): String?

	fun write(secret: String)
}

/** Encrypted with a key that never leaves the hardware, so that a copy of the file is worth nothing. */
class SealedFile(private val context: Context) : Vault {
	private val file = AtomicFile(File(context.noBackupFilesDir, "vpn.key"))

	override fun read(): String? = try {
		val all = file.readFully()
		val cipher = Cipher.getInstance(CIPHER)
		cipher.init(Cipher.DECRYPT_MODE, key() ?: return null, GCMParameterSpec(TAG, all, 0, IV))
		String(cipher.doFinal(all, IV, all.size - IV))
	} catch (_: IOException) {
		null
	} catch (_: GeneralSecurityException) {
		null
	}

	override fun write(secret: String) {
		val cipher = Cipher.getInstance(CIPHER)
		cipher.init(Cipher.ENCRYPT_MODE, key() ?: generate())
		val out = file.startWrite()
		try {
			out.write(cipher.iv + cipher.doFinal(secret.toByteArray()))
			file.finishWrite(out)
		} catch (e: IOException) {
			file.failWrite(out)
			throw e
		}
	}

	private fun key() = KeyStore.getInstance(STORE).apply { load(null) }.getKey(NAME, null) as SecretKey?

	private fun generate(): SecretKey = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).run {
		init(
			KeyGenParameterSpec.Builder(NAME, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
				.setKeySize(256)
				.setBlockModes(KeyProperties.BLOCK_MODE_GCM)
				.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
				.setIsStrongBoxBacked(context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE))
				.build(),
		)
		generateKey()
	}

	private companion object {
		const val STORE = "AndroidKeyStore"
		const val NAME = "server"
		const val CIPHER = "AES/GCM/NoPadding"
		const val IV = 12
		const val TAG = 128
	}
}
