package io.github.asofwar.protocolalpha.app

import java.security.GeneralSecurityException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

/**
 * The cipher with a software AES key instead of the Keystore one: the same
 * AES-GCM calls and blob layout, which a JVM can run.
 */
class KeystoreSecretCipherTest {
    private fun randomKey(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    private val plain = "[interface]\nprivate_key = \"test vector only\"\n".encodeToByteArray()

    @Test
    fun decryptsWhatItEncrypted() {
        val key = randomKey()
        val cipher = KeystoreSecretCipher { key }
        assertContentEquals(plain, cipher.decrypt(cipher.encrypt(plain)))
    }

    @Test
    fun everyMessageGetsAFreshNonce() {
        val key = randomKey()
        val cipher = KeystoreSecretCipher { key }
        val first = cipher.encrypt(plain)
        val second = cipher.encrypt(plain)
        assertEquals(1 + SealedBlob.IV_LEN + plain.size + SealedBlob.TAG_LEN, first.size)
        assertFalse(SealedBlob.open(first).iv.contentEquals(SealedBlob.open(second).iv))
        assertFalse(first.contentEquals(second))
    }

    @Test
    fun asksForTheKeyOnce() {
        val key = randomKey()
        var asked = 0
        val cipher = KeystoreSecretCipher { asked++; key }
        cipher.decrypt(cipher.encrypt(plain))
        cipher.encrypt(plain)
        assertEquals(1, asked)
    }

    @Test
    fun decryptsTheTestVector() {
        // AES-256-GCM, key 00..1f, IV a0..ab, associated data 01 (the version
        // byte), plaintext "alpha profile v1". Computed with the JDK and,
        // independently, with OpenSSL through Python's cryptography package.
        val key = SecretKeySpec(ByteArray(32) { it.toByte() }, "AES")
        val blob = hex(
            "01" + "a0a1a2a3a4a5a6a7a8a9aaab" +
                "87740c4524eb72cd0d03eebf625ab6efb1971cb4298a1fb3d9efc20f6adf2aa1",
        )
        val cipher = KeystoreSecretCipher { key }
        assertContentEquals("alpha profile v1".encodeToByteArray(), cipher.decrypt(blob))
    }

    @Test
    fun rejectsADamagedBlob() {
        val key = randomKey()
        val cipher = KeystoreSecretCipher { key }
        val sealed = cipher.encrypt(plain)
        // Every byte matters: the version is bound as associated data, the IV
        // and ciphertext by the tag.
        for (i in sealed.indices) {
            val damaged = sealed.copyOf()
            damaged[i] = (damaged[i].toInt() xor 0x01).toByte()
            assertFailsWith<GeneralSecurityException>("byte $i") { cipher.decrypt(damaged) }
        }
    }

    @Test
    fun rejectsATruncatedBlob() {
        val key = randomKey()
        val cipher = KeystoreSecretCipher { key }
        val sealed = cipher.encrypt(plain)
        assertFailsWith<GeneralSecurityException> { cipher.decrypt(sealed.copyOf(sealed.size - 1)) }
        assertFailsWith<GeneralSecurityException> { cipher.decrypt(ByteArray(0)) }
    }

    @Test
    fun rejectsABlobOfAnotherKey() {
        val sealed = KeystoreSecretCipher { randomKey() }.encrypt(plain)
        val other = randomKey()
        assertFailsWith<GeneralSecurityException> { KeystoreSecretCipher { other }.decrypt(sealed) }
    }

    private fun hex(text: String): ByteArray =
        ByteArray(text.length / 2) { i -> text.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
}
