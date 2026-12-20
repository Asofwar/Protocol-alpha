package io.github.asofwar.protocolalpha.app

import java.io.ByteArrayInputStream
import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ProfileFileTest {
    private fun text(result: ProfileFile.Result): String = assertIs<ProfileFile.Result.Text>(result).text

    @Test
    fun readsUtf8Text() {
        val profile = "[interface]\naddress = [\"10.77.0.2/32\"] # Туннель\n"
        assertEquals(profile, text(ProfileFile.read(ByteArrayInputStream(profile.encodeToByteArray()))))
    }

    @Test
    fun dropsALeadingByteOrderMark() {
        val bytes = byteArrayOf(0xef.toByte(), 0xbb.toByte(), 0xbf.toByte()) + "[interface]".encodeToByteArray()
        assertEquals("[interface]", text(ProfileFile.read(ByteArrayInputStream(bytes))))
    }

    @Test
    fun acceptsExactlyTheLimitAndRejectsOneByteMore() {
        val limit = ProfileFile.MAX_BYTES
        assertEquals(limit, text(ProfileFile.read(ByteArrayInputStream(ByteArray(limit) { 'a'.code.toByte() }))).length)
        assertEquals(
            ProfileFile.Result.TooLarge,
            ProfileFile.read(ByteArrayInputStream(ByteArray(limit + 1) { 'a'.code.toByte() })),
        )
    }

    @Test
    fun stopsReadingAnEndlessFile() {
        val endless = object : InputStream() {
            var served = 0L

            override fun read(): Int {
                served++
                return 'a'.code
            }
        }
        assertEquals(ProfileFile.Result.TooLarge, ProfileFile.read(endless, limit = 16))
        assertEquals(17L, endless.served)
    }

    @Test
    fun readsAStreamThatComesInSmallPieces() {
        val profile = "[interface]\nmtu = 1380\n".encodeToByteArray()
        val trickle = object : InputStream() {
            var next = 0

            override fun read(): Int = if (next < profile.size) profile[next++].toInt() and 0xff else -1

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (len == 0) return 0
                val byte = read()
                if (byte < 0) return -1
                b[off] = byte.toByte()
                return 1
            }
        }
        assertEquals("[interface]\nmtu = 1380\n", text(ProfileFile.read(trickle)))
    }

    @Test
    fun rejectsBytesThatAreNotUtf8() {
        val latin1 = byteArrayOf('k'.code.toByte(), 0xe9.toByte(), 'y'.code.toByte())
        assertEquals(ProfileFile.Result.NotText, ProfileFile.read(ByteArrayInputStream(latin1)))
        val truncated = "ключ".encodeToByteArray().let { it.copyOf(it.size - 1) }
        assertEquals(ProfileFile.Result.NotText, ProfileFile.read(ByteArrayInputStream(truncated)))
    }

    @Test
    fun rejectsBinaryFilesWithNulBytes() {
        val binary = byteArrayOf('P'.code.toByte(), 'K'.code.toByte(), 3, 4, 0, 0)
        assertEquals(ProfileFile.Result.NotText, ProfileFile.read(ByteArrayInputStream(binary)))
    }

    @Test
    fun wipesItsBufferAfterReading() {
        var buffer: ByteArray? = null
        val profile = "private_key = \"secret\"".encodeToByteArray()
        val spy = object : InputStream() {
            var done = false

            override fun read(): Int = throw UnsupportedOperationException()

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                buffer = b
                if (done) return -1
                done = true
                profile.copyInto(b, off)
                return profile.size
            }
        }
        text(ProfileFile.read(spy))
        val seen = buffer ?: error("the stream was never read")
        assertTrue(seen.all { it == 0.toByte() })
    }
}
