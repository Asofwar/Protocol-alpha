package io.github.asofwar.protocolalpha.desktop

import androidx.compose.ui.ImageComposeScene
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.use
import io.github.asofwar.protocolalpha.tunnel.api.QrCodes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

class QrWindowTest {
    @Test
    fun theDrawnCodeOfAProfileWithPostQuantumKeysCanBeScanned() {
        // As long as a profile with ML-KEM keys (docs/android.md).
        val text = "0123456789abcdef".repeat(150)
        val code = QrCode("home", assertNotNull(QrCodes.encode(text)))
        // The window at its first size, without the title bar.
        val width = 584
        val height = 641
        val luma = ImageComposeScene(width, height) { QrPage(code) }.use { scene ->
            val pixels = IntArray(width * height)
            scene.render().toComposeImageBitmap().readPixels(pixels)
            ByteArray(pixels.size) { pixels[it].toByte() }
        }
        assertEquals(text, QrCodes.decode(luma, width, height))
    }
}
