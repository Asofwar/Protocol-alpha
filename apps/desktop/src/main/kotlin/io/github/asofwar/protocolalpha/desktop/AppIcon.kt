package io.github.asofwar.protocolalpha.desktop

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.group
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/**
 * Icon of the window and the taskbar: the installer icon (`icons/make_icons.py`),
 * a white shield on the teal of the theme, drawn as a vector so that every size
 * stays sharp.
 */
internal val AppIcon: ImageVector = ImageVector.Builder(
    name = "ProtocolAlpha",
    defaultWidth = 64.dp,
    defaultHeight = 64.dp,
    viewportWidth = 1024f,
    viewportHeight = 1024f,
).apply {
    // Rounded square of 824 px with 185 px corners, as in the installer icons.
    path(fill = SolidColor(Color(0xFF006A6A))) {
        moveTo(285f, 100f)
        lineTo(739f, 100f)
        arcTo(185f, 185f, 0f, false, true, 924f, 285f)
        lineTo(924f, 739f)
        arcTo(185f, 185f, 0f, false, true, 739f, 924f)
        lineTo(285f, 924f)
        arcTo(185f, 185f, 0f, false, true, 100f, 739f)
        lineTo(100f, 285f)
        arcTo(185f, 185f, 0f, false, true, 285f, 100f)
        close()
    }
    // The 24-unit shield of ic_launcher_foreground.xml, 30 px per unit, centred.
    group(scaleX = 30f, scaleY = 30f, translationX = 152f, translationY = 144.5f) {
        path(fill = SolidColor(Color.White)) {
            moveTo(12f, 2f)
            lineTo(4f, 5f)
            verticalLineToRelative(6f)
            curveToRelative(0f, 5.25f, 3.4f, 10.15f, 8f, 11.5f)
            curveToRelative(4.6f, -1.35f, 8f, -6.25f, 8f, -11.5f)
            verticalLineTo(5f)
            lineTo(12f, 2f)
            close()
        }
    }
}.build()
