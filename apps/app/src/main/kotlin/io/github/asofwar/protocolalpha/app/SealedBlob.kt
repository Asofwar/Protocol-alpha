package io.github.asofwar.protocolalpha.app

import java.security.GeneralSecurityException

/**
 * Layout of a profile sealed by [KeystoreSecretCipher]:
 *
 * ```
 * version (1 byte) | IV (12 bytes) | AES-GCM ciphertext with its 16-byte tag
 * ```
 *
 * The version byte is also the associated data of AES-GCM, so it cannot be
 * changed without failing the tag check. Only the layout lives here; the
 * cryptography is the platform's AES-GCM.
 */
internal object SealedBlob {
    /** The only version so far. */
    const val VERSION: Byte = 1

    /** GCM nonce length chosen by the cipher (the recommended 96 bits). */
    const val IV_LEN: Int = 12

    /** GCM tag length in bytes. */
    const val TAG_LEN: Int = 16

    /** GCM tag length in bits, as `GCMParameterSpec` takes it. */
    const val TAG_BITS: Int = TAG_LEN * 8

    private const val HEADER_LEN = 1

    /** Associated data of the AES-GCM operation: the header. */
    fun associatedData(): ByteArray = byteArrayOf(VERSION)

    /** The parts of a sealed blob. */
    class Parts(
        /** Nonce of the AES-GCM operation. */
        val iv: ByteArray,
        /** Ciphertext followed by the tag. */
        val ciphertext: ByteArray,
    )

    /** Joins [iv] and [ciphertext] (tag included) behind the version byte. */
    fun seal(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        if (iv.size != IV_LEN) throw GeneralSecurityException("unexpected IV length")
        if (ciphertext.size < TAG_LEN) throw GeneralSecurityException("ciphertext without a tag")
        val out = ByteArray(HEADER_LEN + IV_LEN + ciphertext.size)
        out[0] = VERSION
        iv.copyInto(out, HEADER_LEN)
        ciphertext.copyInto(out, HEADER_LEN + IV_LEN)
        return out
    }

    /** Splits a sealed blob; throws [GeneralSecurityException] on a damaged or foreign one. */
    fun open(blob: ByteArray): Parts {
        if (blob.size < HEADER_LEN + IV_LEN + TAG_LEN) throw GeneralSecurityException("sealed blob is too short")
        if (blob[0] != VERSION) throw GeneralSecurityException("unknown sealed blob version")
        return Parts(
            iv = blob.copyOfRange(HEADER_LEN, HEADER_LEN + IV_LEN),
            ciphertext = blob.copyOfRange(HEADER_LEN + IV_LEN, blob.size),
        )
    }
}
