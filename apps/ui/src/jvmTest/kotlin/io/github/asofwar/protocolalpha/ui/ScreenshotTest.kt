package io.github.asofwar.protocolalpha.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.ImageComposeScene
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.v2.runComposeUiTest
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.ui.screens.InvitationDialog
import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalLevel
import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.jetbrains.skia.EncodedImageFormat
import org.jetbrains.skiko.MainUIDispatcher
import java.awt.EventQueue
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

    private class Rig(traits: PlatformTraits = FakePlatform.ANDROID, updater: FakeUpdater? = null) {
        val codec = FakeCodec()
        val backend = FakeBackend()
        val platform = FakePlatform(traits, updater = updater)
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

    /**
     * Renders the app on the Swing event thread, as a desktop window and `runComposeUiTest` do.
     *
     * Compose posts its delayed layout callbacks to that thread. A scene driven from the test's
     * own thread shares its node list with them without a lock, and closing it then fails now and
     * then with `IllegalArgumentException: LayoutNode … not found in RectList`.
     */
    private fun shoot(name: String, rig: Rig, widthDp: Int = 412, heightDp: Int = 892, fontScale: Float = 1f) {
        runBlocking(MainUIDispatcher) {
            val scale = 2f
            val scene = ImageComposeScene(
                width = (widthDp * scale).toInt(),
                height = (heightDp * scale).toInt(),
                density = Density(scale, fontScale),
            ) {
                check(EventQueue.isDispatchThread()) { "the scene must run on the Swing event thread" }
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
    }

    @Test
    fun tunnelsEmpty() = shoot("01-tunnels-empty", Rig())

    @Test
    fun tunnelsList() {
        val rig = Rig()
        rig.withThreeTunnels()
        runBlocking { rig.settings.update { it.copy(theme = ThemeMode.LIGHT) } }
        shoot("02-tunnels", rig)
    }

    @Test
    fun tunnelsListDark() {
        val rig = Rig()
        rig.withThreeTunnels()
        runBlocking { rig.settings.update { it.copy(theme = ThemeMode.DARK) } }
        shoot("03-tunnels-dark", rig)
    }

    private fun dualStackRig(): Rig {
        val rig = Rig()
        val entry = runBlocking {
            val text = rig.codec.sampleText().replace("10.77.0.2/32", "10.77.0.2/32,fd00::2/128")
            requireNotNull(rig.controller.importProfile(text, "В дороге"))
        }
        rig.backend.force(TunnelState.Up(entry.name, rig.backend.transport))
        rig.controller.open(Screen.TunnelDetail(entry.id))
        return rig
    }

    @Test
    fun exitCheckNarrow() = shoot("exit-check", dualStackRig(), widthDp = 360, heightDp = 960)

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun exitCheckIsManualAndNeverFallsBack() = runComposeUiTest {
        val rig = dualStackRig()
        setContent { AlphaApp(rig.controller) }
        val button = onNodeWithTag("exit-4").performScrollTo()
        assertTrue(rig.backend.exitCalls.isEmpty())
        button.performSemanticsAction(SemanticsActions.RequestFocus).assertIsFocused()
        button.performKeyInput { pressKey(Key.Enter) }
        onNodeWithText("203.0.113.77").assertExists()
        onNodeWithText("36 мс").assertExists()
        onNodeWithTag("exit-6").performScrollTo().performClick()
        onNodeWithText("203.0.113.77").assertDoesNotExist()
        onNodeWithText(Strings.exitUnavailable("IPv6")).assertExists()
        assertEquals(listOf("В дороге" to false, "В дороге" to true), rig.backend.exitCalls)
        rig.backend.force(TunnelState.Down)
        waitForIdle()
        onNodeWithTag("exit-4").assertDoesNotExist()
        onNodeWithText(Strings.exitUnavailable("IPv6")).assertDoesNotExist()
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
    fun wifiRuleHintsOnWindows() {
        val rig = Rig(FakePlatform.DESKTOP.copy(supportsBssid = false))
        val home = rig.withThreeTunnels().first()
        rig.platform.currentWifiName.value = "Office-5G"
        rig.controller.selectTab(Screen.AutoTunnel)
        shoot("windows-auto-wifi", rig, widthDp = 380, heightDp = 1350, fontScale = 1.2f)
        rig.controller.open(Screen.TunnelDetail(home.id))
        shoot("windows-profile-wifi", rig, widthDp = 900, heightDp = 2000)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun currentWifiCanBeSavedFromTheKeyboardOnWindows() = runComposeUiTest {
        val windows = FakePlatform.DESKTOP.copy(supportsBssid = false)
        val rig = Rig(windows)
        val home = rig.withThreeTunnels().first()
        rig.platform.currentWifiName.value = "Office-5G"
        rig.controller.selectTab(Screen.AutoTunnel)
        setContent { AlphaApp(rig.controller) }
        onNodeWithText(Strings.trustedWifiHint(windows)).performScrollTo().assertIsDisplayed()
        val button = onNodeWithTag("add-current").performScrollTo()
        button.performSemanticsAction(SemanticsActions.RequestFocus).assertIsFocused()
        button.performKeyInput { pressKey(Key.Enter) }
        onNodeWithTag("add-current").assertDoesNotExist()
        assertEquals(listOf("Office-5G"), rig.controller.settings.value.autoTunnel.exactWifi)
        runOnIdle { rig.controller.open(Screen.TunnelDetail(home.id)) }
        onNodeWithText(Strings.wifiForTunnelHint(windows)).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun autoTunnelOfTheDesktop() {
        val rig = Rig(traits = FakePlatform.DESKTOP)
        rig.withThreeTunnels()
        rig.platform.currentWifiName.value = "Office-5G"
        rig.platform.autoTunnelNotice.value = "Вы переключили туннель вручную. Правила снова сработают в другой сети."
        rig.controller.selectTab(Screen.AutoTunnel)
        shoot("auto-tunnel-desktop", rig, widthDp = 900, heightDp = 1300)
    }

    @Test
    fun homeWifiOnNarrowScreen() {
        val rig = Rig()
        rig.add("В дороге", "192.0.2.10:51820")
        rig.platform.currentWifiName.value = "Дом 5 ГГц"
        rig.controller.selectTab(Screen.AutoTunnel)
        shoot("home-wifi", rig, widthDp = 360, heightDp = 850)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun homeWifiEnablesAwayAndCanBeForgotten() = runComposeUiTest {
        val rig = Rig()
        val profile = rig.add("В дороге", "192.0.2.10:51820")
        rig.platform.currentWifiName.value = "House*"
        rig.controller.selectTab(Screen.AutoTunnel)
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("home-wifi").performScrollTo().performClick()
        onNodeWithTag("auto-enabled").assertIsOn()
        onNodeWithTag("home-wifi").assertDoesNotExist()
        val saved = requireNotNull(rig.platform.lastSettings).autoTunnel.toSettings()
        assertTrue(saved.onMobile && saved.onWifi)
        assertEquals(listOf("House*"), saved.exactWifi)
        assertEquals(profile.id, saved.defaultTunnel)
        onNodeWithText(Strings.DELETE).performScrollTo().performClick()
        waitForIdle()
        assertTrue(rig.controller.settings.value.autoTunnel.exactWifi.isEmpty())
    }

    @Test
    fun settings() {
        val rig = Rig()
        rig.controller.selectTab(Screen.Settings)
        shoot("07-settings", rig)
    }

    /** A blocked UDP port: the tunnel falls back to HTTPS, which works at the second attempt. */
    private fun journal(): List<JournalEntry> {
        val udp = "203.0.113.10:51820"
        val start = 1_798_034_400_000L
        fun event(seq: Long, seconds: Int, level: JournalLevel, code: String, vararg values: Pair<String, String>, count: Long = 1) =
            JournalEntry(
                seq, start + seconds * 1000L, start + (seconds + (count - 1) * 5) * 1000L, count, level,
                if (code.startsWith("service_")) null else "Дом", code, mapOf(*values),
            )
        return listOf(
            event(1, -90_000, JournalLevel.INFO, "stopped"),
            event(2, 0, JournalLevel.INFO, "service_started", "version" to "0.1.1"),
            event(3, 1, JournalLevel.INFO, "start", "restored" to "true"),
            event(4, 1, JournalLevel.INFO, "connecting", "udp" to udp, "https" to "vpn.example.com:443"),
            event(5, 8, JournalLevel.WARN, "no_answer", "transport" to "udp", "server" to udp, count = 3),
            event(6, 8, JournalLevel.INFO, "https_on"),
            event(7, 9, JournalLevel.WARN, "https_failed", "reason" to "tcp", "detail" to "Connection refused (os error 111)"),
            event(8, 12, JournalLevel.INFO, "https_connected", "server" to "203.0.113.10:443", "framing" to "h2"),
            event(9, 13, JournalLevel.INFO, "connected", "transport" to "https", "server" to "203.0.113.10:443"),
            event(10, 900, JournalLevel.ERROR, "failed", "error" to "the TUN device is gone"),
        )
    }

    @Test
    fun diagnosticsOnPhoneAndDesktop() {
        val entries = journal().dropLast(1) + journal().last().copy(
            code = "https_lost", level = JournalLevel.WARN,
            values = mapOf("reason" to "read_failed", "framing" to "h2", "retry_ms" to "1500"),
        )
        val phone = Rig()
        phone.backend.journal = entries
        phone.controller.open(Screen.Diagnostics)
        runBlocking { phone.settings.update { it.copy(theme = ThemeMode.LIGHT) } }
        shoot("diagnostics", phone)
        shoot("diagnostics-small", phone, widthDp = 320, heightDp = 480, fontScale = 1.3f)
        val desktop = Rig(FakePlatform.DESKTOP)
        desktop.backend.journal = entries
        runBlocking { desktop.settings.update { it.copy(theme = ThemeMode.DARK) } }
        desktop.controller.open(Screen.Diagnostics)
        shoot("diagnostics-desktop", desktop, widthDp = 900, heightDp = 700)
    }

    @Test
    fun journalOnPhone() {
        val rig = Rig()
        rig.backend.journal = journal()
        rig.controller.open(Screen.Journal)
        shoot("journal", rig, heightDp = 1100)
    }

    @Test
    fun journalOnDesktop() {
        val rig = Rig(FakePlatform.DESKTOP)
        rig.backend.journal = journal()
        runBlocking { rig.settings.update { it.copy(theme = ThemeMode.DARK) } }
        rig.controller.open(Screen.Journal)
        shoot("journal-desktop", rig, widthDp = 900, heightDp = 700)
    }

    @Test
    fun emptyJournalWithLargerText() {
        val rig = Rig()
        rig.controller.open(Screen.Journal)
        shoot("journal-empty", rig, widthDp = 320, heightDp = 480, fontScale = 1.3f)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun journalOpensFromATunnelAndCanBeCopiedSavedAndCleared() = runComposeUiTest {
        val rig = Rig(FakePlatform.DESKTOP)
        val entry = rig.add("Дом", "203.0.113.10:51820")
        rig.backend.journal = journal()
        rig.controller.open(Screen.TunnelDetail(entry.id))
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("open-journal").performScrollTo().performClick()
        onNodeWithText("Туннель остановился с ошибкой").assertIsDisplayed()
        onNodeWithTag("journal-copy").performClick()
        val copied = requireNotNull(rig.platform.copied)
        assertTrue("Подключено по HTTPS" in copied && "{https_failed}" in copied, copied)
        onNodeWithTag("journal-save").performClick()
        waitForIdle()
        assertEquals("protocol-alpha-journal.txt" to copied, rig.platform.savedFile)
        onNodeWithTag("journal-clear").performClick()
        waitForIdle()
        assertTrue(rig.backend.journal.isEmpty())
        onNodeWithText(Strings.JOURNAL_EMPTY).assertIsDisplayed()
        onNodeWithTag("journal-copy").assertIsNotEnabled()
        onNodeWithTag("back").performClick()
        onNodeWithTag("open-journal").assertExists()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun diagnosticFiltersApplyToTheScreenAndBothExports() = runComposeUiTest {
        val rig = Rig(FakePlatform.DESKTOP)
        rig.backend.journal = journal()
        rig.controller.open(Screen.Journal)
        setContent { AlphaApp(rig.controller) }
        val button = onNodeWithTag("open-diagnostics")
        button.performSemanticsAction(SemanticsActions.RequestFocus).assertIsFocused()
        button.performKeyInput { pressKey(Key.Enter) }
        onNodeWithTag("diagnostics-problems").performClick().assertIsOn()
        onNodeWithTag("diagnostics-copy").performClick()
        val problems = requireNotNull(rig.platform.copied)
        assertTrue("WARN" in problems && "ERROR" in problems && "INFO" !in problems, problems)
        val search = onNodeWithTag("diagnostics-search")
        search.performTextReplacement("HTTPS_FAILED.TCP")
        onNodeWithText("Соединение отклонено.").assertIsDisplayed()
        onNodeWithText(Strings.diagnosticsHint(1, 10)).assertIsDisplayed()
        onNodeWithTag("diagnostics-copy-7").performClick()
        val line = requireNotNull(rig.platform.copied)
        assertTrue("https_failed.tcp" in line && "Дом" !in line && "203.0.113" !in line && '\n' !in line, line)
        onNodeWithTag("diagnostics-copy").performClick()
        val copy = requireNotNull(rig.platform.copied)
        assertEquals(listOf(line), copy.trimEnd().lines().drop(1))
        onNodeWithTag("diagnostics-save").performClick()
        waitForIdle()
        assertEquals("protocol-alpha-diagnostics.txt" to copy, rig.platform.savedFile)
        search.performTextReplacement("connected")
        onNodeWithTag("diagnostics-empty").assertIsDisplayed()
        onNodeWithTag("diagnostics-save").assertIsNotEnabled()
        onNodeWithTag("diagnostics-copy").assertIsNotEnabled()
        onNodeWithTag("diagnostics-problems").performClick()
        onNodeWithTag("diagnostics-copy-9").assertIsDisplayed()
        onNodeWithTag("back").performClick()
        onNodeWithTag("journal-clear").assertIsEnabled()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun negativeDiagnosticsShowReadErrorsInsteadOfEmptyResults() = runComposeUiTest {
        val rig = Rig()
        rig.backend.journalError = "Служба старой версии"
        rig.controller.open(Screen.Journal)
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("open-diagnostics").performClick()
        onNodeWithText("Служба старой версии").assertIsDisplayed()
        onNodeWithTag("diagnostics-empty").assertDoesNotExist()
        onNodeWithTag("diagnostics-copy").assertIsNotEnabled()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun negativeAnUnreadableJournalSaysWhy() = runComposeUiTest {
        val rig = Rig(FakePlatform.DESKTOP)
        rig.backend.journalError = "Служба старой версии"
        rig.controller.selectTab(Screen.Settings)
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("open-journal").performScrollTo().performClick()
        onNodeWithTag("journal-problem").assertIsDisplayed()
        onNodeWithText("Служба старой версии").assertIsDisplayed()
        onNodeWithText(Strings.JOURNAL_EMPTY).assertDoesNotExist()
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
    fun unavailableAppsOnPhone() {
        val rig = Rig()
        val entry = rig.add("Офис", "203.0.113.10:51820")
        runBlocking { rig.controller.setApps(entry.id, listOf("gone.app"), emptyList()) }
        rig.controller.open(Screen.SplitTunnel(entry.id))
        shoot("missing-apps", rig, widthDp = 360, heightDp = 850)
    }

    @Test
    fun desktopWindow() {
        val rig = Rig(FakePlatform.DESKTOP)
        rig.withThreeTunnels()
        runBlocking { rig.settings.update { it.copy(theme = ThemeMode.LIGHT) } }
        shoot("09-desktop-tunnels", rig, widthDp = 900, heightDp = 620)
    }

    @Test
    fun compactListWithFailureAndLargerText() {
        val rig = Rig()
        val name = "Офис в Санкт-Петербурге"
        rig.add(name, "203.0.113.10:51820")
        rig.add("Дом", "198.51.100.7:51820")
        rig.backend.force(TunnelState.Error(name, "Сервер не отвечает"))
        shoot("10-compact-error", rig, widthDp = 320, heightDp = 640, fontScale = 1.3f)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun openingAnInvitationNeverDownloadsUntilConfirmed() = runComposeUiTest {
        val visible = mutableStateOf(true)
        var requests = 0
        setContent {
            AlphaTheme(ThemeMode.LIGHT) {
                if (visible.value) {
                    InvitationDialog("alpha.example.org", onDismiss = { visible.value = false }) {
                        requests++
                        visible.value = false
                    }
                }
            }
        }
        onNodeWithText("alpha.example.org").assertIsDisplayed()
        onNodeWithTag("cancel").performClick()
        runOnIdle {
            assertEquals(0, requests)
            visible.value = true
        }
        val take = onNodeWithTag("get-profile")
        take.performSemanticsAction(SemanticsActions.RequestFocus).assertIsFocused()
        take.performKeyInput { pressKey(Key.Enter) }
        waitForIdle()
        assertEquals(1, requests)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun navigationFollowsWindowSizeAndKeepsTheSelectedTab() = runComposeUiTest {
        val rig = Rig(FakePlatform.DESKTOP)
        val width = mutableStateOf(340.dp)
        setContent {
            Box(Modifier.requiredSize(width.value, 560.dp)) { AlphaApp(rig.controller) }
        }
        onNodeWithTag("bottom-tabs").assertIsDisplayed()
        onNodeWithTag("tab-settings").performClick()
        runOnIdle { width.value = 880.dp }
        onNodeWithTag("bottom-tabs").assertDoesNotExist()
        onNodeWithTag("sidebar").assertIsDisplayed()
        onNodeWithTag("tab-settings").assertIsSelected()
        onNodeWithText(Strings.THEME).assertIsDisplayed()
        onNodeWithText(Strings.START_ON_BOOT).assertDoesNotExist()
        onNodeWithText(Strings.SYSTEM_VPN).assertDoesNotExist()
        onNodeWithTag("tab-tunnels").performClick()
        onNodeWithText(Strings.IMPORT_QR).assertDoesNotExist()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun resizeKeepsAnUnsavedProfile() = runComposeUiTest {
        val rig = Rig()
        rig.controller.open(Screen.TunnelEditor(null))
        val width = mutableStateOf(360.dp)
        setContent {
            Box(Modifier.requiredSize(width.value, 560.dp)) { AlphaApp(rig.controller) }
        }
        onNodeWithTag("field-name").performTextReplacement("Командировка")
        runOnIdle { width.value = 920.dp }
        onNodeWithText("Командировка").assertIsDisplayed()
        onNodeWithTag("save").assertIsDisplayed()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun keyboardToggleAndProfileHaveSeparateActions() = runComposeUiTest {
        val rig = Rig()
        rig.add("Дом", "203.0.113.10:51820")
        setContent { AlphaApp(rig.controller) }
        val toggle = onNodeWithTag("switch-Дом")
        toggle.performSemanticsAction(SemanticsActions.RequestFocus).assertIsFocused()
        toggle.performKeyInput { pressKey(Key.Enter) }
        toggle.assertIsOn()
        onNodeWithTag("tunnel-list").assertIsDisplayed()
        onNodeWithTag("tunnel-Дом").performClick()
        onNodeWithTag("detail-switch").assertIsOn()
        assertEquals(listOf("Дом"), rig.backend.started)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun permissionRefusalKeepsProfileOff() = runComposeUiTest {
        val rig = Rig()
        rig.add("Дом", "203.0.113.10:51820")
        rig.platform.vpnAllowed = false
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("switch-Дом").performClick()
        onNodeWithText(Strings.MSG_VPN_DENIED).assertExists()
        assertTrue(rig.backend.started.isEmpty())
        assertEquals(TunnelState.Down, rig.backend.state.value)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun observedNamesAreNotManualPatterns() = runComposeUiTest {
        val rig = Rig()
        rig.withThreeTunnels()
        rig.platform.currentWifiName.value = "Home-*"
        rig.controller.selectTab(Screen.AutoTunnel)
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("add-current").performScrollTo().performClick()
        waitForIdle()
        assertEquals(listOf("Home-*"), rig.controller.settings.value.autoTunnel.exactWifi)
        assertTrue("Home-*" !in rig.controller.settings.value.autoTunnel.trustedWifi)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun autoShortcutAndSettingsRowsHaveOneToggleAction() = runComposeUiTest {
        val rig = Rig()
        rig.withThreeTunnels()
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("auto-shortcut").performClick()
        onNodeWithTag("tab-auto").assertIsSelected()
        onNodeWithTag("auto-enabled").assertIsOn().performClick()
        onNodeWithTag("auto-enabled").assertIsOff()
        onNodeWithTag("tab-tunnels").performClick()
        onNodeWithTag("auto-shortcut").assertDoesNotExist()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun filteringAppsKeepsSelectionsThatAreOffScreen() = runComposeUiTest {
        val rig = Rig()
        val entry = rig.add("Работа", "203.0.113.10:51820")
        rig.controller.open(Screen.SplitTunnel(entry.id))
        setContent { AlphaApp(rig.controller) }
        onNodeWithText(Strings.APPS_ONLY).performClick()
        onNodeWithTag("app-org.mozilla.firefox").performScrollTo().performClick()
        onNodeWithTag("app-search").performTextReplacement("NothingMatches")
        onNodeWithText(Strings.SPLIT_EMPTY).assertExists()
        onNodeWithTag("app-search").performTextReplacement("Telegram")
        onNodeWithTag("app-org.telegram.messenger").performScrollTo().performClick()
        onNodeWithTag("save-apps").performClick()
        waitForIdle()
        val view = runBlocking { rig.controller.describe(entry.id) }
        assertEquals(listOf("org.mozilla.firefox", "org.telegram.messenger"), view?.includedApps)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun unavailablePackagesAreVisibleAndRemovable() = runComposeUiTest {
        val rig = Rig()
        val entry = rig.add("Офис", "203.0.113.10:51820")
        runBlocking { rig.controller.setApps(entry.id, listOf("gone.app"), emptyList()) }
        rig.controller.open(Screen.SplitTunnel(entry.id))
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("save-apps").assertIsNotEnabled()
        onNodeWithText(Strings.SPLIT_UNAVAILABLE).assertExists()
        onNodeWithTag("app-org.mozilla.firefox").performScrollTo().performClick()
        onNodeWithTag("only-selected").performScrollTo().performClick()
        onNodeWithTag("app-org.telegram.messenger").assertDoesNotExist()
        onNodeWithTag("app-gone.app").performScrollTo().performClick()
        onNodeWithTag("app-gone.app").assertDoesNotExist()
        onNodeWithTag("save-apps").assertIsEnabled().performClick()
        waitForIdle()
        val view = runBlocking { rig.controller.describe(entry.id) }
        assertEquals(listOf("org.mozilla.firefox"), view?.includedApps)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun emptySelectionCannotSilentlyRouteAllApps() = runComposeUiTest {
        val rig = Rig()
        val entry = rig.add("Дом", "203.0.113.10:51820")
        rig.controller.open(Screen.SplitTunnel(entry.id))
        setContent { AlphaApp(rig.controller) }
        onNodeWithText(Strings.APPS_ONLY).performClick()
        onNodeWithTag("save-apps").assertIsNotEnabled()
        onNodeWithText(Strings.APPS_EXCEPT).performClick()
        onNodeWithTag("save-apps").assertIsNotEnabled()
        onNodeWithText(Strings.APPS_ALL).performClick()
        onNodeWithTag("save-apps").assertIsEnabled()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun unreadableProfileCannotBeSavedWithAnEmptyAppSelection() = runComposeUiTest {
        val rig = Rig()
        val entry = rig.add("Дом", "203.0.113.10:51820")
        rig.controller.open(Screen.SplitTunnel(entry.id))
        rig.codec.gone = true
        setContent { AlphaApp(rig.controller) }
        waitForIdle()
        onNodeWithTag("save-apps").assertDoesNotExist()
        onNodeWithTag("tunnel-list").assertIsDisplayed()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun cancellingWarningsNeverSharesOrDeletesAProfile() = runComposeUiTest {
        val rig = Rig()
        val entry = rig.add("Дом", "203.0.113.10:51820")
        rig.controller.open(Screen.TunnelDetail(entry.id))
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("export").performClick()
        onNodeWithText(Strings.EXPORT_TEXT).assertIsDisplayed()
        onNodeWithTag("cancel").performClick()
        assertEquals(null, rig.platform.shownQr)
        assertEquals(null, rig.platform.savedFile)
        onNodeWithTag("delete").performClick()
        onNodeWithTag("cancel").performClick()
        assertEquals(entry.id, rig.controller.tunnels.value.single().id)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun aTunnelWithoutItsDnsSaysSo() = runComposeUiTest {
        val rig = Rig(FakePlatform.DESKTOP)
        val entry = rig.add("Дом", "203.0.113.10:51820")
        rig.backend.force(TunnelState.Up("Дом", Transport.UDP))
        rig.controller.open(Screen.TunnelDetail(entry.id))
        setContent { AlphaApp(rig.controller) }
        waitForIdle()
        onNodeWithTag("dns-exposed").assertDoesNotExist()
        rig.backend.force(TunnelState.Up("Дом", Transport.UDP, dnsApplied = false))
        waitForIdle()
        onNodeWithText(Strings.DNS_EXPOSED).assertIsDisplayed()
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

    @Test
    fun updateBanner() {
        val updater = FakeUpdater(UpdateInfo("0.1.1", available = "0.2.0"))
        val rig = Rig(FakePlatform.DESKTOP, updater)
        rig.withThreeTunnels()
        runBlocking { rig.settings.update { it.copy(theme = ThemeMode.LIGHT) } }
        shoot("11-update-banner", rig, widthDp = 900, heightDp = 620)
    }

    @Test
    fun updateBannerOnANarrowScreenWithLargerText() {
        val problem = UpdateProblem.APP_OPEN
        val rig = Rig(updater = FakeUpdater(UpdateInfo("0.1.1", available = "0.2.0", problem = problem)))
        rig.add("Дом", "203.0.113.10:51820")
        runBlocking { rig.settings.update { it.copy(theme = ThemeMode.DARK) } }
        shoot("12-update-banner-narrow", rig, widthDp = 320, heightDp = 640, fontScale = 1.3f)
    }

    @Test
    fun updateSettings() {
        val rig = Rig(FakePlatform.DESKTOP, FakeUpdater(UpdateInfo("0.1.1", checkedMs = 1)))
        runBlocking { rig.settings.update { it.copy(theme = ThemeMode.LIGHT) } }
        rig.controller.selectTab(Screen.Settings)
        shoot("13-update-settings", rig, widthDp = 900, heightDp = 620)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun aNewVersionIsInstalledFromTheList() = runComposeUiTest {
        val updater = FakeUpdater()
        val rig = Rig(FakePlatform.DESKTOP, updater)
        rig.add("Дом", "203.0.113.10:51820")
        setContent { AlphaApp(rig.controller) }
        onNodeWithTag("update-banner").assertDoesNotExist()
        updater.info.value = UpdateInfo("0.1.1", available = "0.2.0")
        waitForIdle()
        onNodeWithText(Strings.updateAvailable("0.2.0")).assertIsDisplayed()
        onNodeWithText(Strings.UPDATE_HINT).assertIsDisplayed()
        // The tunnels stay in reach below it.
        onNodeWithTag("switch-Дом").assertIsDisplayed().performClick()
        waitForIdle()
        onNodeWithText(Strings.UPDATE_HINT_TUNNEL).assertIsDisplayed()
        onNodeWithTag("update-banner-get").performClick()
        waitForIdle()
        assertEquals(listOf("install"), updater.calls)
        updater.info.value = UpdateInfo("0.1.1", available = "0.2.0", phase = UpdatePhase.DOWNLOADING, progress = 45)
        waitForIdle()
        onNodeWithText(Strings.updateDownloading(45)).assertIsDisplayed()
        onNodeWithTag("update-banner-get").assertIsNotEnabled()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun androidDoesNotPromiseToOpenTheAppAgain() = runComposeUiTest {
        val updater = FakeUpdater(UpdateInfo("0.1.1", available = "0.2.0", reopens = false))
        val rig = Rig(updater = updater)
        rig.add("Дом", "203.0.113.10:51820")
        setContent { AlphaApp(rig.controller) }
        onNodeWithText(Strings.UPDATE_HINT_ANDROID).assertIsDisplayed()
        onNodeWithTag("switch-Дом").performClick()
        waitForIdle()
        onNodeWithText(Strings.UPDATE_HINT_TUNNEL_ANDROID).assertIsDisplayed()
        onNodeWithTag("tab-settings").performClick()
        onNodeWithText(Strings.UPDATE_AUTO_HINT_ANDROID).assertExists()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun whereTheAppCannotInstallItOpensThePage() = runComposeUiTest {
        val updater = FakeUpdater(UpdateInfo("0.1.1", available = "0.2.0", canInstall = false))
        val rig = Rig(FakePlatform.DESKTOP, updater)
        setContent { AlphaApp(rig.controller) }
        // Above the empty list too.
        onNodeWithText(Strings.UPDATE_HINT_PAGE).assertIsDisplayed()
        onNodeWithTag("update-banner-get").performClick()
        onNodeWithTag("tab-settings").performClick()
        onNodeWithText(Strings.UPDATE_NOTIFY).assertExists()
        onNodeWithTag("update-get").performScrollTo().performClick()
        waitForIdle()
        assertEquals(listOf("page", "page"), updater.calls)
        // Without the messages only the settings speak about it.
        onNodeWithTag("update-automatic").performScrollTo().performClick()
        waitForIdle()
        onNodeWithText(Strings.UPDATE_OFF_HINT).assertExists()
        onNodeWithTag("update-get").assertExists()
        onNodeWithTag("tab-tunnels").performClick()
        waitForIdle()
        onNodeWithTag("update-banner").assertDoesNotExist()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun updatesAreCheckedAndTurnedOffInTheSettings() = runComposeUiTest {
        val updater = FakeUpdater()
        val rig = Rig(FakePlatform.DESKTOP, updater)
        rig.controller.selectTab(Screen.Settings)
        setContent { AlphaApp(rig.controller) }
        onNodeWithText(Strings.UPDATE_NOT_CHECKED).assertExists()
        onNodeWithTag("update-check").performScrollTo().performClick()
        onNodeWithTag("update-automatic").assertIsOn().performClick()
        waitForIdle()
        onNodeWithTag("update-automatic").assertIsOff()
        assertEquals(listOf("check", "automatic false"), updater.calls)
        // A service from before the updates, or a platform without them.
        updater.info.value = null
        waitForIdle()
        onNodeWithText(Strings.UPDATES).assertDoesNotExist()
    }
}
