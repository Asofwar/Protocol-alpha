package io.github.asofwar.protocolalpha.ui

import androidx.compose.ui.ImageComposeScene
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.compose.ui.unit.Density
import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.jetbrains.skia.EncodedImageFormat
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Renders every screen to PNG with fake data (CI uploads `build/screenshots` as an
 * artifact for review) and drives a few clicks through the real composables.
 */
class ScreenshotTest {
    private val outDir = File(System.getProperty("screenshots.dir") ?: "build/screenshots")

    private class Rig(traits: PlatformTraits = FakePlatform.ANDROID) {
        val codec = FakeCodec()
        val backend = FakeBackend()
        val platform = FakePlatform(traits)
        val store = InMemoryTunnelStore()
        val settings = JsonSettingsStore(null)
        val controller = AppController(CoroutineScope(Dispatchers.Unconfined), store, backend, codec, settings, platform)

        fun add(name: String, endpoint: String, https: String? = null, pq: Boolean = false): TunnelEntry = runBlocking {
            requireNotNull(controller.importProfile(codec.sampleText(endpoint, https, pq), name))
        }

        fun withThreeTunnels(): List<TunnelEntry> {
            val home = add("Дом", "203.0.113.10:51820", "vpn.example.com", pq = true)
            val work = add("Работа", "198.51.100.7:51820")
            val dacha = add("Дача", "192.0.2.44:443")
            runBlocking {
                store.setWifiEntries(work.id, listOf("Office*", "aa:bb:cc:*"))
                settings.update {
                    it.copy(
                        autoTunnel = it.autoTunnel.copy(
                            enabled = true,
                            trustedWifi = listOf("Home-5G", "!Cafe*"),
                            useWildcards = true,
                            defaultTunnel = home.id,
                        ),
                    )
                }
            }
            backend.transport = Transport.HTTPS
            backend.upStats = backend.upStats.copy(endpoint = "https://203.0.113.10:443")
            backend.force(TunnelState.Up("Дом", Transport.HTTPS))
            return listOf(home, work, dacha)
        }
    }

    private fun shoot(name: String, rig: Rig, widthDp: Int = 412, heightDp: Int = 892) {
        val scale = 2f
        val scene = ImageComposeScene(
            width = (widthDp * scale).toInt(),
            height = (heightDp * scale).toInt(),
            density = Density(scale),
        ) {
            AlphaApp(rig.controller)
        }
        try {
            var image = scene.render(0)
            // Let effects (profile loading, stats) run and the UI settle.
            for (frame in 1..6) image = scene.render(frame * 250_000_000L)
            val png = requireNotNull(image.encodeToData(EncodedImageFormat.PNG)).bytes
            outDir.mkdirs()
            File(outDir, "$name.png").writeBytes(png)
            assertTrue(png.size > 1000, "screenshot $name is empty")
        } finally {
            scene.close()
        }
    }

    @Test
    fun tunnelsEmpty() = shoot("01-tunnels-empty", Rig())

    @Test
    fun tunnelsList() {
        val rig = Rig()
        rig.withThreeTunnels()
        shoot("02-tunnels", rig)
    }

    @Test
    fun tunnelsListDark() {
        val rig = Rig()
        rig.withThreeTunnels()
        runBlocking { rig.settings.update { it.copy(theme = ThemeMode.DARK) } }
        shoot("03-tunnels-dark", rig)
    }

    @Test
    fun tunnelDetail() {
        val rig = Rig()
        val (home) = rig.withThreeTunnels()
        rig.controller.open(Screen.TunnelDetail(home.id))
        shoot("04-detail", rig)
    }

    @Test
    fun tunnelEditorNew() {
        val rig = Rig()
        rig.controller.open(Screen.TunnelEditor(null))
        shoot("05-editor-new", rig)
    }

    @Test
    fun autoTunnel() {
        val rig = Rig()
        rig.withThreeTunnels()
        rig.platform.wifiAccess.value = WifiAccess.NEEDS_PERMISSION
        rig.platform.currentWifiName.value = "Office-5G"
        rig.controller.selectTab(Screen.AutoTunnel)
        shoot("06-auto-tunnel", rig, heightDp = 1400)
    }

    @Test
    fun settings() {
        val rig = Rig()
        rig.controller.selectTab(Screen.Settings)
        shoot("07-settings", rig)
    }

    @Test
    fun splitTunnel() {
        val rig = Rig()
        val (home) = rig.withThreeTunnels()
        runBlocking { rig.controller.setApps(home.id, emptyList(), listOf("com.example.bank")) }
        rig.controller.open(Screen.TunnelDetail(home.id))
        rig.controller.open(Screen.SplitTunnel(home.id))
        shoot("08-split-tunnel", rig)
    }

    @Test
    fun desktopWindow() {
        val rig = Rig(FakePlatform.DESKTOP)
        rig.withThreeTunnels()
        shoot("09-desktop-tunnels", rig, widthDp = 900, heightDp = 620)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun switchStartsAndStopsTunnel() = runComposeUiTest {
        val rig = Rig()
        rig.add("Дом", "203.0.113.10:51820")
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("switch-Дом").performClick()
        waitForIdle()
        assertEquals(listOf("Дом"), rig.backend.started)
        assertEquals(TunnelState.Up("Дом", Transport.UDP), rig.backend.state.value)
        onNodeWithTag("switch-Дом").performClick()
        waitForIdle()
        assertEquals(TunnelState.Down, rig.backend.state.value)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun deleteFromDetail() = runComposeUiTest {
        val rig = Rig()
        rig.add("Дом", "203.0.113.10:51820")
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("tunnel-Дом").performClick()
        waitForIdle()
        onNodeWithTag("delete").performClick()
        onNodeWithTag("confirm-delete").performClick()
        waitForIdle()
        assertTrue(rig.controller.tunnels.value.isEmpty())
        onNodeWithText(Strings.EMPTY_TITLE).assertExists()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun exportOffersQrCodeAfterTheWarning() = runComposeUiTest {
        val rig = Rig()
        rig.add("Дом", "203.0.113.10:51820")
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("tunnel-Дом").performClick()
        waitForIdle()
        onNodeWithTag("export").performClick()
        onNodeWithText(Strings.EXPORT_TEXT).assertExists()
        onNodeWithTag("export-qr").performClick()
        waitForIdle()
        assertEquals("Дом", rig.platform.shownQr?.first)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun editorRemovesAndAddsPostQuantumKeys() = runComposeUiTest {
        val rig = Rig()
        rig.controller.open(Screen.TunnelEditor(null))
        setContent { AlphaApp(rig.controller) }
        waitForIdle()
        onNodeWithTag("field-server-pq-key").assertExists()
        onNodeWithTag("remove-pq-keys").performScrollTo().performClick()
        waitForIdle()
        onNodeWithTag("field-server-pq-key").assertDoesNotExist()
        onNodeWithText(Strings.PQ_OFF_HINT).assertExists()
        onNodeWithTag("add-pq-keys").performScrollTo().performClick()
        waitForIdle()
        onNodeWithTag("field-server-pq-key").assertExists()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun exportHasNoQrCodeWhereThePlatformCannotShowIt() = runComposeUiTest {
        val rig = Rig(FakePlatform.DESKTOP)
        rig.add("Дом", "203.0.113.10:51820")
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("tunnel-Дом").performClick()
        waitForIdle()
        onNodeWithTag("export").performClick()
        onNodeWithTag("export-qr").assertDoesNotExist()
        onNodeWithTag("export-file").assertExists()
    }
}
