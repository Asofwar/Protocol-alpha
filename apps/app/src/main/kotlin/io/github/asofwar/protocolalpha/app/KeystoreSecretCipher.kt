package io.github.asofwar.protocolalpha.app

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import io.github.asofwar.protocolalpha.ui.SecretCipher
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * [SecretCipher] for the stored profiles: AES-256-GCM with a key that lives in
 * the Android Keystore and never leaves it (ROADMAP.md T-20). The blob layout
 * is [SealedBlob]; every message gets a fresh nonce from the Keystore.
 *
 * The key needs no user authentication and no unlocked screen: the system
 * starts the always-on VPN after a reboot or a crash while the phone may be
 * locked, and the tunnel must come up then too.
 */
internal class KeystoreSecretCipher(
    private val keySource: () -> SecretKey,
) : SecretCipher {
    /** The Keystore key under [alias], created on first use. */
    constructor(alias: String = KEY_ALIAS) : this({ keystoreKey(alias) })

    private val lock = Any()
    private var key: SecretKey? = null

    // One key per process; two threads must not create two keys under one alias.
    private fun key(): SecretKey = synchronized(lock) {
        key ?: keySource().also { key = it }
    }

    override fun encrypt(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        // No IV given: the provider picks a random one for every message.
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(SealedBlob.associatedData())
        val ciphertext = cipher.doFinal(plain)
        return SealedBlob.seal(cipher.iv, ciphertext)
    }

    override fun decrypt(sealed: ByteArray): ByteArray {
        val parts = SealedBlob.open(sealed)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(SealedBlob.TAG_BITS, parts.iv))
        cipher.updateAAD(SealedBlob.associatedData())
        // Throws AEADBadTagException on a damaged blob or another key.
        return cipher.doFinal(parts.ciphertext)
    }

    companion object {
        /** Alias of the profile key in the Android Keystore. */
        const val KEY_ALIAS: String = "protocolalpha.profiles.v1"

        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_BITS = 256

        private fun keystoreKey(alias: String): SecretKey {
            val store = KeyStore.getInstance(ANDROID_KEYSTORE)
            store.load(null)
            (store.getKey(alias, null) as? SecretKey)?.let { return it }
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(KEY_BITS)
                // The caller cannot choose the nonce, so it cannot repeat one.
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .build()
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            generator.init(spec)
            return generator.generateKey()
        }
    }
}
