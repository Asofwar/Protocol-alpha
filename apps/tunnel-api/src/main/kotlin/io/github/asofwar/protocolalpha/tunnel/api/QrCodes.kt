package io.github.asofwar.protocolalpha.tunnel.api

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.WriterException
import com.google.zxing.common.BitMatrix
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.nio.ByteBuffer

/**
 * Profiles as QR codes (ROADMAP T-20.3c), with ZXing: plain Java, so it runs
 * in JVM tests as on the phone.
 *
 * A profile with ML-KEM keys is about 2–2.5 KB (docs/android.md §1), which
 * needs a QR code of version 35 to 40. Encoding uses error correction L,
 * the level with the most room and the largest modules for a given text: a
 * code shown on a screen is not damaged, it only has to be sharp enough to
 * read. Decoding tries hard (every row of the frame), so such dense codes
 * are found.
 */
public object QrCodes {
    /**
     * Most bytes of text one QR code holds: version 40, level L, byte mode
     * (ISO/IEC 18004, table 7). A text with characters beyond ASCII also
     * carries a UTF-8 marker (ECI), one byte less.
     */
    public const val MAX_BYTES: Int = 2953

    /** Quiet zone around the code, in modules, as the standard asks. */
    private const val MARGIN = 4

    /** Colours of [pixels]: opaque black and white. */
    public const val BLACK: Int = -0x1000000
    public const val WHITE: Int = -0x1

    /**
     * The QR code of [text], one pixel per module with the quiet zone; null
     * when the text is empty or does not fit in a QR code. The caller clears
     * the matrix once drawn: it holds the profile's keys.
     */
    public fun encode(text: String): BitMatrix? {
        if (text.isEmpty() || utf8Length(text) > MAX_BYTES) return null
        val hints = HashMap<EncodeHintType, Any>()
        hints[EncodeHintType.ERROR_CORRECTION] = ErrorCorrectionLevel.L
        hints[EncodeHintType.MARGIN] = MARGIN
        // ASCII reads the same in ZXing's default ISO-8859-1; only other text
        // needs the UTF-8 marker, which costs room.
        if (text.any { it.code >= 0x80 }) hints[EncodeHintType.CHARACTER_SET] = Charsets.UTF_8.name()
        return try {
            QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
        } catch (e: WriterException) {
            // Too long for version 40 after all.
            null
        } catch (e: IllegalArgumentException) {
            null
        }
    }

    /** ARGB pixels of [matrix], row by row: [BLACK] modules on [WHITE]. */
    public fun pixels(matrix: BitMatrix): IntArray {
        val width = matrix.width
        val pixels = IntArray(width * matrix.height)
        for (y in 0 until matrix.height) {
            val row = y * width
            for (x in 0 until width) pixels[row + x] = if (matrix.get(x, y)) BLACK else WHITE
        }
        return pixels
    }

    /**
     * Text of a QR code found in a grey [luma] image ([width] × [height], one
     * byte per pixel, as the Y plane of a camera frame), or null when there
     * is none. Camera frames are untrusted input: any failure of the decoder
     * counts as "no code".
     */
    public fun decode(luma: ByteArray, width: Int, height: Int): String? {
        if (width <= 0 || height <= 0 || luma.size.toLong() < width.toLong() * height) return null
        val hints = HashMap<DecodeHintType, Any>()
        hints[DecodeHintType.POSSIBLE_FORMATS] = listOf(BarcodeFormat.QR_CODE)
        hints[DecodeHintType.TRY_HARDER] = true
        // Codes without an encoding marker are taken as UTF-8, which ASCII is too.
        hints[DecodeHintType.CHARACTER_SET] = Charsets.UTF_8.name()
        // Light modules on dark, as some apps draw them in a dark theme.
        hints[DecodeHintType.ALSO_INVERTED] = true
        return try {
            val source = PlanarYUVLuminanceSource(luma, width, height, 0, 0, width, height, false)
            MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(source)), hints).text
        } catch (e: ReaderException) {
            null
        } catch (e: RuntimeException) {
            null
        }
    }

    /**
     * Copies the Y plane of a camera frame from [buffer] (starting at its
     * position; the position is not moved) into a packed [width] × [height]
     * array, dropping the row padding of [rowStride]. Null when the sizes do
     * not fit the buffer. The caller wipes the result: it may show a profile.
     */
    public fun luma(buffer: ByteBuffer, width: Int, height: Int, rowStride: Int, pixelStride: Int): ByteArray? {
        if (width <= 0 || height <= 0 || pixelStride <= 0) return null
        val rowSpan = (width - 1).toLong() * pixelStride + 1
        if (rowStride < rowSpan) return null
        val needed = (height - 1).toLong() * rowStride + rowSpan
        val size = width.toLong() * height
        if (needed > buffer.remaining() || size > Int.MAX_VALUE) return null
        val out = ByteArray(size.toInt())
        val base = buffer.position()
        if (pixelStride == 1) {
            val rows = buffer.duplicate()
            for (y in 0 until height) {
                rows.position(base + y * rowStride)
                rows.get(out, y * width, width)
            }
        } else {
            for (y in 0 until height) {
                val row = base + y * rowStride
                for (x in 0 until width) out[y * width + x] = buffer.get(row + x * pixelStride)
            }
        }
        return out
    }

    /** Bytes of [text] in UTF-8, counted without making a copy of it. */
    public fun utf8Length(text: String): Int {
        var bytes = 0
        var i = 0
        while (i < text.length) {
            val c = text[i]
            bytes += when {
                c.code < 0x80 -> 1
                c.code < 0x800 -> 2
                c.isHighSurrogate() && i + 1 < text.length && text[i + 1].isLowSurrogate() -> {
                    i++
                    4
                }
                // A lone surrogate becomes '?' in UTF-8, one byte; counting 3 errs on the safe side.
                else -> 3
            }
            i++
        }
        return bytes
    }
}
