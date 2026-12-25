package io.github.asofwar.protocolalpha.tunnel.api

import com.google.zxing.common.BitMatrix
import java.nio.ByteBuffer
import java.util.Base64
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class QrCodesTest {
    // Test-only values from a fixed seed: shaped like real keys, not keys of anything.
    private val random = Random(20_3)

    private fun base64(bytes: Int): String = Base64.getEncoder().encodeToString(random.nextBytes(bytes))

    /** A profile of docs/android.md §1 with ML-KEM keys: about 2.2 KB. */
    private fun pqProfile(): String = """
        [interface]
        private_key = "${base64(32)}"
        pq_private_key = "${base64(64)}"
        address = ["10.77.0.2/32", "fd77::2/128"]
        dns = ["1.1.1.1", "2606:4700:4700::1111"]
        mtu = 1380
        padding = "bucket"
        excluded_apps = ["com.example.bank"]

        [[peer]]
        public_key = "${base64(32)}"
        pq_public_key = "${base64(1184)}"
        psk = "${base64(32)}"
        endpoint = "203.0.113.10:51820"
        https_endpoint = "vpn.example.com:8443"
        https_path = "/own-secret-path"
        transport = "auto"
        allowed_ips = ["0.0.0.0/0", "::/0"]
        keepalive = 25
    """.trimIndent() + "\n"

    /** Draws [matrix] as a grey camera plane: [scale] pixels per module, rows [padding] bytes longer. */
    private class Plane(val bytes: ByteArray, val width: Int, val height: Int, val rowStride: Int)

    private fun draw(matrix: BitMatrix, scale: Int, padding: Int = 0, invert: Boolean = false): Plane {
        val width = matrix.width * scale
        val height = matrix.height * scale
        val stride = width + padding
        val bytes = ByteArray(stride * height) { 0x5a }
        for (y in 0 until height) {
            for (x in 0 until width) {
                val dark = matrix.get(x / scale, y / scale) != invert
                bytes[y * stride + x] = if (dark) 0x10 else 0xf0.toByte()
            }
        }
        return Plane(bytes, width, height, stride)
    }

    private fun scan(plane: Plane): String? {
        val luma = assertNotNull(QrCodes.luma(ByteBuffer.wrap(plane.bytes), plane.width, plane.height, plane.rowStride, 1))
        return QrCodes.decode(luma, plane.width, plane.height)
    }

    private fun version(matrix: BitMatrix): Int = (matrix.width - 8 - 17) / 4

    @Test
    fun profileWithPostQuantumKeysRoundTrips() {
        val text = pqProfile()
        assertTrue(text.length in 2_000..QrCodes.MAX_BYTES, "profile is ${text.length} bytes")
        val matrix = assertNotNull(QrCodes.encode(text))
        // A dense code, as the scanner must read.
        assertTrue(version(matrix) >= 30, "version ${version(matrix)}")
        assertEquals(text, scan(draw(matrix, scale = 3)))
    }

    @Test
    fun roundTripsThroughAPaddedCameraPlane() {
        val text = pqProfile()
        val matrix = assertNotNull(QrCodes.encode(text))
        // Camera planes pad their rows; the padding must not leak into the image.
        assertEquals(text, scan(draw(matrix, scale = 3, padding = 64)))
    }

    @Test
    fun invertedCodeIsFound() {
        val matrix = assertNotNull(QrCodes.encode("light on dark"))
        assertEquals("light on dark", scan(draw(matrix, scale = 4, invert = true)))
    }

    @Test
    fun textBeyondAsciiRoundTrips() {
        val text = "# Дом, дача 🏠\n" + pqProfile()
        val matrix = assertNotNull(QrCodes.encode(text))
        assertEquals(text, scan(draw(matrix, scale = 3)))
    }

    @Test
    fun fullestCodeStillDecodes() {
        val text = "a".repeat(QrCodes.MAX_BYTES)
        val matrix = assertNotNull(QrCodes.encode(text))
        assertEquals(40, version(matrix))
        assertEquals(text, scan(draw(matrix, scale = 3)))
    }

    @Test
    fun tooLongOrEmptyTextHasNoCode() {
        assertNull(QrCodes.encode(""))
        assertNull(QrCodes.encode("a".repeat(QrCodes.MAX_BYTES + 1)))
        // 2 bytes per letter in UTF-8.
        assertNull(QrCodes.encode("д".repeat(QrCodes.MAX_BYTES / 2 + 1)))
        // The UTF-8 marker takes the last byte of room.
        assertNull(QrCodes.encode("д" + "a".repeat(QrCodes.MAX_BYTES - 2)))
        // A profile at the core's limit of 64 KiB.
        assertNull(QrCodes.encode("a".repeat(64 * 1024)))
    }

    @Test
    fun blankNoiseAndBrokenFramesHaveNoCode() {
        assertNull(QrCodes.decode(ByteArray(640 * 480) { 0xf0.toByte() }, 640, 480))
        assertNull(QrCodes.decode(Random(1).nextBytes(640 * 480), 640, 480))
        assertNull(QrCodes.decode(ByteArray(10), 640, 480))
        assertNull(QrCodes.decode(ByteArray(0), 0, 0))
        assertNull(QrCodes.decode(ByteArray(16), -4, -4))
    }

    @Test
    fun damagedCodeHasNoWrongText() {
        val matrix = assertNotNull(QrCodes.encode(pqProfile()))
        val plane = draw(matrix, scale = 3)
        // Paint over the middle third: far beyond what level L corrects.
        for (y in plane.height / 3 until plane.height * 2 / 3) {
            for (x in 0 until plane.width) plane.bytes[y * plane.rowStride + x] = 0xf0.toByte()
        }
        assertNull(scan(plane))
    }

    @Test
    fun lumaDropsRowPaddingAndHonoursPixelStride() {
        // 3 × 2 pixels in rows of 5 bytes, then pixels 2 bytes apart in rows of 7.
        val packed = ByteBuffer.wrap(byteArrayOf(1, 2, 3, 9, 9, 4, 5, 6))
        assertContentEquals(byteArrayOf(1, 2, 3, 4, 5, 6), QrCodes.luma(packed, 3, 2, 5, 1))
        val spread = ByteBuffer.wrap(byteArrayOf(1, 9, 2, 9, 3, 9, 9, 4, 9, 5, 9, 6))
        assertContentEquals(byteArrayOf(1, 2, 3, 4, 5, 6), QrCodes.luma(spread, 3, 2, 7, 2))
        // Starts at the buffer's position and leaves it there.
        val offset = ByteBuffer.wrap(byteArrayOf(7, 7, 1, 2, 3, 4))
        offset.position(2)
        assertContentEquals(byteArrayOf(1, 2, 3, 4), QrCodes.luma(offset, 2, 2, 2, 1))
        assertEquals(2, offset.position())
    }

    @Test
    fun lumaRejectsSizesThatDoNotFit() {
        val buffer = ByteBuffer.wrap(ByteArray(10))
        assertNull(QrCodes.luma(buffer, 4, 3, 4, 1))
        assertNull(QrCodes.luma(buffer, 4, 2, 3, 1))
        assertNull(QrCodes.luma(buffer, 4, 2, 4, 0))
        assertNull(QrCodes.luma(buffer, 4, 2, 4, -1))
        assertNull(QrCodes.luma(buffer, 4, 2, 0, 1))
        assertNull(QrCodes.luma(buffer, 4, 2, -4, 1))
        assertNull(QrCodes.luma(buffer, 1, 1, Int.MIN_VALUE, 1))
        assertNull(QrCodes.luma(buffer, 0, 2, 4, 1))
        assertNull(QrCodes.luma(buffer, 2, -1, 4, 1))
        assertNull(QrCodes.luma(buffer, Int.MAX_VALUE, 2, Int.MAX_VALUE, 1))
    }

    @Test
    fun pixelsAreBlackModulesOnWhite() {
        val matrix = BitMatrix(2, 2)
        matrix.set(0, 0)
        matrix.set(1, 1)
        assertContentEquals(
            intArrayOf(QrCodes.BLACK, QrCodes.WHITE, QrCodes.WHITE, QrCodes.BLACK),
            QrCodes.pixels(matrix),
        )
    }

    @Test
    fun utf8LengthMatchesTheEncoder() {
        for (text in listOf("", "profile", "Дом", "🏠", "a\u0800b", "x\uD800y")) {
            val expected = if (text == "x\uD800y") 5 else text.encodeToByteArray().size
            assertEquals(expected, QrCodes.utf8Length(text), text)
        }
    }
}
