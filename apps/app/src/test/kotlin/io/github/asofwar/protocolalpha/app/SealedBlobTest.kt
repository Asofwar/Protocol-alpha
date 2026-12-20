package io.github.asofwar.protocolalpha.app

import java.security.GeneralSecurityException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

class SealedBlobTest {
    private val iv = ByteArray(SealedBlob.IV_LEN) { (0xa0 + it).toByte() }
    private val ciphertext = ByteArray(SealedBlob.TAG_LEN + 3) { it.toByte() }

    @Test
    fun layoutIsVersionThenIvThenCiphertext() {
        val blob = SealedBlob.seal(iv, ciphertext)
        val expected = byteArrayOf(1) + iv + ciphertext
        assertContentEquals(expected, blob)
        assertContentEquals(byteArrayOf(1), SealedBlob.associatedData())
    }

    @Test
    fun openSplitsWhatSealJoined() {
        val parts = SealedBlob.open(SealedBlob.seal(iv, ciphertext))
        assertContentEquals(iv, parts.iv)
        assertContentEquals(ciphertext, parts.ciphertext)
    }

    @Test
    fun rejectsTruncatedBlobs() {
        val blob = SealedBlob.seal(iv, ciphertext)
        for (size in listOf(0, 1, 1 + SealedBlob.IV_LEN, 1 + SealedBlob.IV_LEN + SealedBlob.TAG_LEN - 1)) {
            assertFailsWith<GeneralSecurityException> { SealedBlob.open(blob.copyOf(size)) }
        }
    }

    @Test
    fun rejectsAnUnknownVersion() {
        for (version in listOf(0, 2, 0xff)) {
            val blob = SealedBlob.seal(iv, ciphertext)
            blob[0] = version.toByte()
            assertFailsWith<GeneralSecurityException> { SealedBlob.open(blob) }
        }
    }

    @Test
    fun sealRejectsAWrongIvOrAMissingTag() {
        assertFailsWith<GeneralSecurityException> { SealedBlob.seal(ByteArray(16), ciphertext) }
        assertFailsWith<GeneralSecurityException> { SealedBlob.seal(iv, ByteArray(SealedBlob.TAG_LEN - 1)) }
    }
}
