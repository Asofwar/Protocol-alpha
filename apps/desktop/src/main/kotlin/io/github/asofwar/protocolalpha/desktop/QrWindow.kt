package io.github.asofwar.protocolalpha.desktop

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.type
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogWindow
import androidx.compose.ui.window.rememberDialogState
import com.google.zxing.common.BitMatrix
import io.github.asofwar.protocolalpha.ui.AlphaTheme
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.ThemeMode

/** Profile [title] as a QR code; [matrix] holds its keys. */
class QrCode(val title: String, val matrix: BitMatrix)

/** Shows [code] for a phone to scan, in a window that can be enlarged for dense codes. */
@Composable
fun QrWindow(code: QrCode, onClose: () -> Unit) {
    DialogWindow(
        onCloseRequest = onClose,
        state = rememberDialogState(size = DpSize(600.dp, 680.dp)),
        title = "${Strings.EXPORT_QR}: ${code.title}",
        icon = AppIcon,
        onKeyEvent = { event ->
            (event.key == Key.Escape && event.type == KeyEventType.KeyDown).also { if (it) onClose() }
        },
    ) { QrPage(code) }
}

@Composable
internal fun QrPage(code: QrCode) {
    AlphaTheme(ThemeMode.SYSTEM) {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Column(Modifier.padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                QrImage(code, Modifier.weight(1f).fillMaxWidth())
                Text(
                    DesktopStrings.QR_HINT,
                    Modifier.padding(top = 12.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}

/**
 * The modules of [code], black on white in any theme, each a whole number of
 * pixels wide so that they stay sharp. Drawn straight from the matrix: no
 * bitmap with the keys is left behind.
 */
@Composable
private fun QrImage(code: QrCode, modifier: Modifier) {
    Canvas(modifier.semantics { contentDescription = "${Strings.EXPORT_QR}: ${code.title}" }) {
        val modules = code.matrix.width
        val scale = maxOf(1, size.minDimension.toInt() / modules)
        val side = (modules * scale).toFloat()
        val left = ((size.width - side) / 2).toInt()
        val top = ((size.height - side) / 2).toInt()
        drawRect(Color.White, Offset(left.toFloat(), top.toFloat()), Size(side, side))
        for (y in 0 until modules) {
            for (x in 0 until modules) {
                if (code.matrix.get(x, y)) {
                    drawRect(
                        Color.Black,
                        Offset((left + x * scale).toFloat(), (top + y * scale).toFloat()),
                        Size(scale.toFloat(), scale.toFloat()),
                    )
                }
            }
        }
    }
}
