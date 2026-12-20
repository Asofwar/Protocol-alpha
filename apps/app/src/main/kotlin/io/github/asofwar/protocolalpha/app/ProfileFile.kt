package io.github.asofwar.protocolalpha.app

import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** Reads a profile file the user picked for import (docs/android.md §1). */
internal object ProfileFile {
    /**
     * Longest profile in bytes: `MAX_PROFILE_LEN` of the Rust core
     * (crates/alpha-android/src/profile.rs), which rejects anything longer.
     */
    const val MAX_BYTES: Int = 64 * 1024

    /** Name for a picked file whose name the provider does not tell. */
    const val DEFAULT_NAME: String = "profile.toml"

    /** Outcome of [read]. */
    sealed interface Result {
        /** The file as text, without a leading byte order mark. */
        class Text(val text: String) : Result

        /** Longer than [MAX_BYTES]. */
        data object TooLarge : Result

        /** Not UTF-8 text (a binary file, another encoding). */
        data object NotText : Result
    }

    /**
     * Reads at most [limit] bytes of [input] as UTF-8. The byte and char
     * buffers it fills are wiped before it returns: the file holds keys.
     * Closing [input] is up to the caller.
     */
    fun read(input: InputStream, limit: Int = MAX_BYTES): Result {
        // One byte more than allowed tells a full file from a longer one.
        val buffer = ByteArray(limit + 1)
        try {
            var size = 0
            while (size < buffer.size) {
                val n = input.read(buffer, size, buffer.size - size)
                if (n < 0) break
                size += n
            }
            if (size > limit) return Result.TooLarge
            return decode(buffer, size)
        } finally {
            buffer.fill(0)
        }
    }

    private fun decode(bytes: ByteArray, size: Int): Result {
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val chars: CharBuffer = try {
            decoder.decode(ByteBuffer.wrap(bytes, 0, size))
        } catch (e: CharacterCodingException) {
            return Result.NotText
        }
        try {
            val start = if (chars.isNotEmpty() && chars[0] == BOM) 1 else 0
            for (i in start until chars.length) {
                // Valid UTF-8 with NUL bytes is a binary file, not a profile.
                if (chars[i] == '\u0000') return Result.NotText
            }
            return Result.Text(chars.subSequence(start, chars.length).toString())
        } finally {
            if (chars.hasArray()) chars.array().fill('\u0000')
        }
    }

    private const val BOM = '\uFEFF'
}
