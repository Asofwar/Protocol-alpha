package io.github.asofwar.protocolalpha.desktop

import androidx.compose.ui.geometry.Size
import kotlin.test.Test
import kotlin.test.assertEquals

class AppIconTest {
    @Test
    fun windowIconLoadsFromThePackagedResource() {
        assertEquals(Size(512f, 512f), AppIcon.intrinsicSize)
    }
}
