package io.github.asofwar.protocolalpha.desktop

import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.graphics.toComposeImageBitmap
import org.jetbrains.skia.Image

/** Shared by the window, taskbar and service status screen. */
internal val AppIcon: BitmapPainter by lazy {
    val data = checkNotNull(DesktopApp::class.java.getResourceAsStream("/protocol-alpha.png")).use { it.readBytes() }
    Image.makeFromEncoded(data).use { image ->
        BitmapPainter(image.toComposeImageBitmap(), filterQuality = FilterQuality.Medium)
    }
}
