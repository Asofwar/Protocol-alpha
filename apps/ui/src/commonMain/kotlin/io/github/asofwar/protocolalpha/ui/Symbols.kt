package io.github.asofwar.protocolalpha.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathBuilder
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/** Line icons share a 24 dp grid and use the surrounding control's tint. */
internal object Symbols {
    val shield = lineIcon("Shield") {
        moveTo(12f, 2.5f)
        curveTo(14.5f, 4.1f, 17.6f, 5f, 20f, 5.5f)
        lineTo(20f, 11f)
        curveTo(20f, 16.1f, 16.6f, 19.9f, 12f, 21.5f)
        curveTo(7.4f, 19.9f, 4f, 16.1f, 4f, 11f)
        lineTo(4f, 5.5f)
        curveTo(6.4f, 5f, 9.5f, 4.1f, 12f, 2.5f)
        close()
    }

    val automatic = lineIcon("Automatic") {
        moveTo(13.5f, 2f)
        lineTo(4.7f, 13.4f)
        lineTo(11f, 13.4f)
        lineTo(10.5f, 22f)
        lineTo(19.3f, 10.6f)
        lineTo(13f, 10.6f)
        close()
    }

    val file = lineIcon("Document") {
        moveTo(14f, 2.5f)
        lineTo(7f, 2.5f)
        curveTo(5.4f, 2.5f, 5f, 3.4f, 5f, 4.5f)
        lineTo(5f, 19.5f)
        curveTo(5f, 21f, 6f, 21.5f, 7f, 21.5f)
        lineTo(17f, 21.5f)
        curveTo(18.5f, 21.5f, 19f, 20.8f, 19f, 19.5f)
        lineTo(19f, 7.5f)
        close()
        moveTo(14f, 3f)
        lineTo(14f, 8f)
        lineTo(19f, 8f)
        moveTo(9f, 12f)
        lineTo(15f, 12f)
        moveTo(9f, 16f)
        lineTo(13f, 16f)
    }

    val qr = lineIcon("QR code") {
        for ((x, y) in listOf(3f to 3f, 14f to 3f, 3f to 14f)) {
            moveTo(x, y)
            lineTo(x + 7, y)
            lineTo(x + 7, y + 7)
            lineTo(x, y + 7)
            close()
            moveTo(x + 3.5f, y + 3.25f)
            lineTo(x + 3.5f, y + 3.75f)
        }
        moveTo(14f, 14f)
        lineTo(17.5f, 14f)
        lineTo(17.5f, 17.5f)
        lineTo(21f, 17.5f)
        moveTo(14f, 17.5f)
        lineTo(14f, 21f)
        moveTo(18f, 21f)
        lineTo(21f, 21f)
        moveTo(21f, 14f)
        lineTo(21f, 14.2f)
    }

    val clipboard = lineIcon("Clipboard") {
        moveTo(8f, 5f)
        lineTo(5f, 5f)
        lineTo(5f, 21f)
        lineTo(19f, 21f)
        lineTo(19f, 5f)
        lineTo(16f, 5f)
        moveTo(8.5f, 3f)
        lineTo(15.5f, 3f)
        lineTo(15.5f, 7f)
        lineTo(8.5f, 7f)
        close()
        moveTo(9f, 12f)
        lineTo(15f, 12f)
        moveTo(9f, 16f)
        lineTo(13f, 16f)
    }

    val download = lineIcon("Download") {
        moveTo(12f, 3f)
        lineTo(12f, 15.5f)
        moveTo(6.5f, 10.5f)
        lineTo(12f, 16f)
        lineTo(17.5f, 10.5f)
        moveTo(5f, 20.5f)
        lineTo(19f, 20.5f)
    }

    val chevron = lineIcon("Chevron") {
        moveTo(9f, 5f)
        lineTo(16f, 12f)
        lineTo(9f, 19f)
    }

    val back = lineIcon("Back") {
        moveTo(15.5f, 3.5f)
        lineTo(7f, 12f)
        lineTo(15.5f, 20.5f)
    }
}

private fun lineIcon(name: String, draw: PathBuilder.() -> Unit): ImageVector = ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f).apply {
    path(
        stroke = SolidColor(Color.Black),
        strokeLineWidth = 1.9f,
        strokeLineCap = StrokeCap.Round,
        strokeLineJoin = StrokeJoin.Round,
        pathBuilder = draw,
    )
}.build()
