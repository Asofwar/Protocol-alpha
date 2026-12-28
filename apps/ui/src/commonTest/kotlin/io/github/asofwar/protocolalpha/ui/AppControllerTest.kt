@file:OptIn(ExperimentalCoroutinesApi::class)

package io.github.asofwar.protocolalpha.ui

import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AppControllerTest {
    private class Rig(scope: TestScope, traits: PlatformTraits = FakePlatform.ANDROID, updater: FakeUpdater? = null) {
        val codec = FakeCodec()
        val backend = FakeBackend()
        val platform = FakePlatform(traits, updater = updater)
        val store = InMemoryTunnelStore()
        val settings = JsonSettingsStore(null)
        val controller = AppController(scope, store, backend, codec, settings, platform)
        val messages = mutableListOf<String>()

        init {
            // Unconfined: the collector subscribes now and records each message as it is
            // emitted, without waiting for the scheduler to run background work.
            scope.backgroundScope.launch(UnconfinedTestDispatcher(scope.testScheduler)) {
                controller.messages.toList(messages)
            }
        }
    }

    @Test
    fun importFromClipboardGivesUniqueNames() = runTest {
        val rig = Rig(this)
        rig.platform.clipboard = rig.codec.sampleText()
        rig.controller.importFromClipboard()
        rig.controller.importFromClipboard()
        advanceUntilIdle()
        assertEquals(listOf("Туннель", "Туннель 2"), rig.controller.tunnels.value.map { it.name })
        assertEquals("203.0.113.10:51820", rig.controller.tunnels.value.first().server)
        assertEquals(listOf(Strings.MSG_IMPORTED, Strings.MSG_IMPORTED), rig.messages)
    }

    @Test
    fun importFileUsesFileName() = runTest {
        val rig = Rig(this)
        rig.platform.pickedFile = PickedFile("home-server.toml", rig.codec.sampleText())
        rig.controller.importFromFile()
        advanceUntilIdle()
        assertEquals("home-server", rig.controller.tunnels.value.single().name)
    }

    @Test
    fun badProfileIsReportedNotStored() = runTest {
        val rig = Rig(this)
        rig.platform.clipboard = "this is not a profile"
        rig.controller.importFromClipboard()
        advanceUntilIdle()
        assertTrue(rig.controller.tunnels.value.isEmpty())
        assertTrue(rig.messages.single().startsWith(Strings.MSG_BAD_PROFILE))
    }

    @Test
    fun emptyClipboard() = runTest {
        val rig = Rig(this)
        rig.controller.importFromClipboard()
        advanceUntilIdle()
        assertEquals(listOf(Strings.MSG_CLIPBOARD_EMPTY), rig.messages)
    }

    @Test
    fun toggleStartsStopsAndTellsAutoTunneling() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Дом"))
        rig.controller.setTunnelEnabled(entry.id, true)
        advanceUntilIdle()
        assertEquals(TunnelState.Up("Дом", rig.backend.transport), rig.controller.tunnelState.value)
        assertEquals(entry.id, rig.controller.settings.value.lastTunnelId)
        rig.controller.setTunnelEnabled(entry.id, false)
        advanceUntilIdle()
        assertEquals(TunnelState.Down, rig.controller.tunnelState.value)
        assertEquals(listOf<String?>(entry.id, null), rig.platform.manualToggles)
    }

    @Test
    fun refusedVpnPermissionDoesNotStart() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Дом"))
        rig.platform.vpnAllowed = false
        rig.controller.setTunnelEnabled(entry.id, true)
        advanceUntilIdle()
        assertEquals(TunnelState.Down, rig.controller.tunnelState.value)
        assertTrue(rig.backend.started.isEmpty())
        assertEquals(Strings.MSG_VPN_DENIED, rig.messages.last())
    }

    @Test
    fun deletingRunningTunnelStopsItAndForgetsReferences() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Дом"))
        rig.controller.setTunnelEnabled(entry.id, true)
        rig.controller.updateAutoTunnel { it.copy(enabled = true, defaultTunnel = entry.id, mobileTunnel = entry.id) }
        advanceUntilIdle()
        rig.controller.open(Screen.TunnelDetail(entry.id))
        rig.controller.deleteTunnel(entry.id)
        advanceUntilIdle()
        assertEquals(TunnelState.Down, rig.controller.tunnelState.value)
        assertTrue(rig.controller.tunnels.value.isEmpty())
        val prefs = rig.controller.settings.value.autoTunnel
        assertNull(prefs.defaultTunnel)
        assertNull(prefs.mobileTunnel)
        assertNull(rig.controller.settings.value.lastTunnelId)
        assertEquals(listOf<Screen>(Screen.Tunnels), rig.controller.backStack.value)
        assertEquals(prefs, rig.platform.lastSettings?.autoTunnel)
    }

    @Test
    fun newTunnelInEditor() = runTest {
        val rig = Rig(this)
        rig.controller.open(Screen.TunnelEditor(null))
        val session = assertNotNull(rig.controller.openEditor(null))
        val draft = session.initial.copy(
            addresses = "10.77.0.5/32",
            serverKey = "S3rv3rPubl1cK3yBase64AAAAAAAAAAAAAAAAAAAAAAA=",
            endpoint = "198.51.100.7:51820",
        )
        assertTrue(rig.controller.saveEditor(session, draft))
        val entry = rig.controller.tunnels.value.single()
        assertEquals("Туннель", entry.name)
        assertEquals(Screen.TunnelDetail(entry.id), rig.controller.backStack.value.last())
        val view = assertNotNull(rig.controller.describe(entry.id))
        assertEquals(session.publicKey.value, view.publicKey)
        assertEquals(listOf("0.0.0.0/0", "::/0"), view.allowedIps)
        session.close()
    }

    @Test
    fun editorRejectsMissingServerAndBadNumbers() = runTest {
        val rig = Rig(this)
        val session = assertNotNull(rig.controller.openEditor(null))
        assertFalse(rig.controller.saveEditor(session, session.initial.copy(addresses = "10.77.0.5/32")))
        assertFalse(
            rig.controller.saveEditor(
                session,
                session.initial.copy(addresses = "10.77.0.5/32", serverKey = "k", endpoint = "1.2.3.4:5", mtu = "big"),
            ),
        )
        advanceUntilIdle()
        assertTrue(rig.controller.tunnels.value.isEmpty())
        assertEquals("${Strings.MSG_BAD_PROFILE}: ${Strings.MTU}", rig.messages.last())
    }

    @Test
    fun editingRunningTunnelRestartsIt() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Дом"))
        rig.controller.setTunnelEnabled(entry.id, true)
        advanceUntilIdle()
        val session = assertNotNull(rig.controller.openEditor(entry.id))
        assertTrue(rig.controller.saveEditor(session, session.initial.copy(name = "Дача")))
        assertEquals(listOf("Дом", "Дача"), rig.backend.started)
        assertEquals("Дача", rig.controller.tunnels.value.single().name)
    }

    @Test
    fun importedHttpsCaStaysWithTheOriginalEndpoint() = runTest {
        val rig = Rig(this)
        val ca = "dGVzdENB"
        val address = "gate.example.org:8443"
        val text = rig.codec.sampleText(https = address, pq = true) + "https_ca_der = $ca\n"
        val entry = assertNotNull(rig.controller.importProfile(text, "Дом"))
        val session = assertNotNull(rig.controller.openEditor(entry.id))
        for (target in listOf("", "other.example.org:8443", "gate.example.org:443")) {
            assertFalse(rig.controller.saveEditor(session, session.initial.copy(httpsEndpoint = target)))
            advanceUntilIdle()
            assertEquals("${Strings.MSG_BAD_PROFILE}: ${Strings.HTTPS_CA_ADDRESS}", rig.messages.last())
        }
        assertTrue(rig.controller.saveEditor(session, session.initial.copy(name = "Дача", httpsEndpoint = " $address ")))
        session.close()
        val saved = rig.store.load(entry.id)
        assertEquals(address, saved.peer.httpsEndpoint)
        assertEquals(ca, saved.peer.httpsCaDer)
        saved.wipe()
    }

    @Test
    fun publicHttpsEndpointCanStillBeChanged() = runTest {
        val rig = Rig(this)
        val text = rig.codec.sampleText(https = "gate.example.org")
        val entry = assertNotNull(rig.controller.importProfile(text, "Дом"))
        val session = assertNotNull(rig.controller.openEditor(entry.id))
        assertTrue(rig.controller.saveEditor(session, session.initial.copy(httpsEndpoint = "other.example.org")))
        session.close()
        val saved = rig.store.load(entry.id)
        assertEquals("other.example.org", saved.peer.httpsEndpoint)
        assertNull(saved.peer.httpsCaDer)
        saved.wipe()
    }

    @Test
    fun editingKeepsPostQuantumKeys() = runTest {
        val rig = Rig(this)
        val own = rig.codec.generatePqKeyPair()
        val server = rig.codec.generatePqKeyPair()
        val text = rig.codec.sampleText().trimEnd() +
            "\npq_private_key = ${own.privateKey.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }}" +
            "\npq_public_key = ${server.publicKey}\n"
        val entry = assertNotNull(rig.controller.importProfile(text, "Дом"))
        val session = assertNotNull(rig.controller.openEditor(entry.id))
        assertTrue(rig.controller.saveEditor(session, session.initial.copy(name = "Дача")))
        val saved = rig.store.load(entry.id)
        assertContentEquals(own.privateKey, saved.pqPrivateKey)
        assertEquals(server.publicKey, saved.peer.pqPublicKey)
        saved.wipe()
    }

    @Test
    fun newTunnelGetsPostQuantumKeys() = runTest {
        val rig = Rig(this)
        val session = assertNotNull(rig.controller.openEditor(null))
        val pq = assertNotNull(session.pqPublicKey.value)
        val server = rig.codec.generatePqKeyPair()
        // A key pasted with line breaks is taken without them.
        val pasted = server.publicKey.chunked(76).joinToString("\n")
        val draft = session.initial.copy(addresses = "10.77.0.5/32", serverKey = "k", endpoint = "1.2.3.4:5", serverPqKey = pasted)
        assertTrue(rig.controller.saveEditor(session, draft))
        val entry = rig.controller.tunnels.value.single()
        val saved = rig.store.load(entry.id)
        assertEquals(pq, rig.codec.pqPublicKeyOf(assertNotNull(saved.pqPrivateKey)))
        assertEquals(server.publicKey, saved.peer.pqPublicKey)
        saved.wipe()
        val view = assertNotNull(rig.controller.describe(entry.id))
        assertEquals(pq, view.pqPublicKey)
        assertEquals(server.publicKey, view.serverPqKey)
        assertTrue(view.postQuantum)
    }

    @Test
    fun postQuantumKeysCanBeRemovedAndAdded() = runTest {
        val rig = Rig(this)
        val session = assertNotNull(rig.controller.openEditor(null))
        val first = assertNotNull(session.pqPublicKey.value)
        assertTrue(session.generatePqKeys())
        assertNotEquals(first, session.pqPublicKey.value)

        session.removePqKeys()
        assertNull(session.pqPublicKey.value)
        val draft = session.initial.copy(addresses = "10.77.0.5/32", serverKey = "k", endpoint = "1.2.3.4:5")
        assertTrue(rig.controller.saveEditor(session, draft))
        val entry = rig.controller.tunnels.value.single()
        val saved = rig.store.load(entry.id)
        assertNull(saved.pqPrivateKey)
        assertNull(saved.peer.pqPublicKey)
        saved.wipe()
        val view = assertNotNull(rig.controller.describe(entry.id))
        assertNull(view.pqPublicKey)
        assertFalse(view.postQuantum)

        val again = assertNotNull(rig.controller.openEditor(entry.id))
        assertNull(again.pqPublicKey.value)
        assertTrue(again.generatePqKeys())
        assertTrue(rig.controller.saveEditor(again, again.initial))
        val resaved = rig.store.load(entry.id)
        assertEquals(again.pqPublicKey.value, rig.codec.pqPublicKeyOf(assertNotNull(resaved.pqPrivateKey)))
        resaved.wipe()
    }

    @Test
    fun negativeServerPostQuantumKeyNeedsTheDevicesOwn() = runTest {
        val rig = Rig(this)
        val session = assertNotNull(rig.controller.openEditor(null))
        session.removePqKeys()
        val server = rig.codec.generatePqKeyPair()
        val draft = session.initial.copy(
            addresses = "10.77.0.5/32",
            serverKey = "k",
            endpoint = "1.2.3.4:5",
            serverPqKey = server.publicKey,
        )
        assertFalse(rig.controller.saveEditor(session, draft))
        assertTrue(rig.controller.tunnels.value.isEmpty())
        assertEquals("${Strings.MSG_BAD_PROFILE}: ${Strings.PQ_NEEDS_OWN_KEY}", rig.messages.last())
    }

    @Test
    fun negativePostQuantumKeyFailureKeepsOldKeys() = runTest {
        val rig = Rig(this)
        val session = assertNotNull(rig.controller.openEditor(null))
        val before = session.pqPublicKey.value
        rig.codec.gone = true
        assertFalse(session.generatePqKeys())
        assertEquals(before, session.pqPublicKey.value)
    }

    @Test
    fun regeneratedKeysChangePublicKey() = runTest {
        val rig = Rig(this)
        val session = assertNotNull(rig.controller.openEditor(null))
        val before = session.publicKey.value
        session.regenerateKeys()
        assertTrue(before != session.publicKey.value)
    }

    @Test
    fun codecFailuresAreReportedNotThrown() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Дом"))
        val session = assertNotNull(rig.controller.openEditor(null))
        val before = session.publicKey.value
        rig.codec.gone = true

        assertNull(rig.controller.describe(entry.id))
        assertNull(rig.controller.openEditor(null))
        assertNull(rig.controller.openEditor(entry.id))
        rig.controller.exportTunnel(entry.id)
        advanceUntilIdle()
        assertNull(rig.platform.savedFile)
        assertFalse(session.regenerateKeys())
        assertEquals(before, session.publicKey.value)
        assertEquals(List(4) { Strings.MSG_FAILED }, rig.messages.drop(1))
    }

    @Test
    fun splitTunnelAppsAreSaved() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Дом"))
        assertTrue(rig.controller.setApps(entry.id, emptyList(), listOf("com.example.bank")))
        assertEquals(listOf("com.example.bank"), rig.controller.describe(entry.id)?.excludedApps)
    }

    @Test
    fun exportWritesProfileText() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Дом"))
        rig.controller.exportTunnel(entry.id)
        advanceUntilIdle()
        val (name, text) = assertNotNull(rig.platform.savedFile)
        assertEquals("Дом.toml", name)
        assertTrue(text.contains("public_key"))
    }

    @Test
    fun qrCodeShowsProfileText() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Дом"))
        rig.controller.showTunnelQr(entry.id)
        advanceUntilIdle()
        val (title, text) = assertNotNull(rig.platform.shownQr)
        assertEquals("Дом", title)
        // The same text as the file export, so either import reads it.
        rig.codec.parseProfile("x", text).wipe()
        assertEquals(listOf(Strings.MSG_IMPORTED), rig.messages)
    }

    @Test
    fun qrCodeTooLargeSaysSo() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Дом"))
        rig.platform.qrFits = false
        rig.controller.showTunnelQr(entry.id)
        advanceUntilIdle()
        assertNull(rig.platform.shownQr)
        assertEquals(listOf(Strings.MSG_IMPORTED, Strings.MSG_QR_TOO_LARGE), rig.messages)
    }

    @Test
    fun qrCodeWithoutTheCodecSaysFailed() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Дом"))
        rig.codec.gone = true
        rig.controller.showTunnelQr(entry.id)
        advanceUntilIdle()
        assertNull(rig.platform.shownQr)
        assertEquals(listOf(Strings.MSG_IMPORTED, Strings.MSG_FAILED), rig.messages)
    }

    @Test
    fun qrCodeOfAMissingTunnelShowsNothing() = runTest {
        val rig = Rig(this)
        rig.controller.showTunnelQr("missing")
        advanceUntilIdle()
        assertNull(rig.platform.shownQr)
        assertEquals(listOf(Strings.MSG_FAILED), rig.messages)
    }

    @Test
    fun navigation() = runTest {
        val rig = Rig(this)
        val c = rig.controller
        assertFalse(c.back())
        c.selectTab(Screen.Settings)
        assertTrue(c.back())
        assertEquals(listOf<Screen>(Screen.Tunnels), c.backStack.value)
        c.open(Screen.TunnelDetail("x"))
        c.open(Screen.TunnelEditor("x"))
        assertTrue(c.back())
        assertEquals(Screen.TunnelDetail("x"), c.backStack.value.last())
    }

    @Test
    fun homeWifiRejectsStaleConsentAndKeepsCustomRules() = runTest {
        val rig = Rig(this)
        val a = requireNotNull(rig.controller.importProfile(rig.codec.sampleText(), "A"))
        val b = requireNotNull(rig.controller.importProfile(rig.codec.sampleText(), "B"))
        rig.settings.update { it.copy(lastTunnelId = b.id, autoTunnel = it.autoTunnel.copy(wifiTunnel = a.id)) }
        rig.platform.currentWifiName.value = "Office"
        rig.controller.rememberWifi("Home", true)
        advanceUntilIdle()
        assertNull(rig.platform.lastSettings)
        rig.platform.vpnAllowed = false
        rig.controller.rememberWifi("Office", true)
        advanceUntilIdle()
        assertNull(rig.platform.lastSettings)
        rig.platform.vpnAllowed = true
        rig.platform.wifiAccess.value = WifiAccess.NEEDS_PERMISSION
        rig.controller.rememberWifi("Office", true)
        advanceUntilIdle()
        assertNull(rig.platform.lastSettings)
        rig.platform.wifiAccess.value = WifiAccess.GRANTED
        repeat(2) { rig.controller.rememberWifi("Office", true) }
        advanceUntilIdle()
        val prefs = requireNotNull(rig.platform.lastSettings).autoTunnel
        assertEquals(b.id, prefs.defaultTunnel)
        assertEquals(a.id, prefs.wifiTunnel)
        assertEquals(listOf("Office"), prefs.exactWifi)
    }

    @Test
    fun wifiEntriesFeedAutoTunnelRules() = runTest {
        val rig = Rig(this)
        val entry = assertNotNull(rig.controller.importProfile(rig.codec.sampleText(), "Работа"))
        rig.controller.setWifiEntries(entry.id, listOf("Office*"))
        advanceUntilIdle()
        val rules = rig.controller.tunnels.value.toRules()
        assertEquals(listOf("Office*"), rules.single().wifiEntries)
    }

    @Test
    fun updateActionsReachTheUpdater() = runTest {
        val updater = FakeUpdater()
        val rig = Rig(this, updater = updater)
        rig.controller.checkForUpdate()
        rig.controller.installUpdate()
        rig.controller.openUpdatePage()
        rig.controller.setAutomaticUpdates(false)
        advanceUntilIdle()
        assertEquals(listOf("check", "install", "page", "automatic false"), updater.calls)
        assertEquals(false, rig.controller.update.value?.automatic)
        assertTrue(rig.messages.isEmpty())
        updater.gone = true
        rig.controller.installUpdate()
        advanceUntilIdle()
        assertEquals(listOf(Strings.MSG_FAILED), rig.messages)
    }

    @Test
    fun withoutAnUpdaterNothingIsSaidAboutUpdates() = runTest {
        val rig = Rig(this)
        rig.controller.installUpdate()
        advanceUntilIdle()
        assertNull(rig.controller.update.value)
        assertTrue(rig.messages.isEmpty())
    }

    @Test
    fun theUpdateSaysTheMostUrgentThing() {
        val known = UpdateInfo(installed = "0.1.0", available = "0.2.0", checkedMs = 1)
        assertEquals(Strings.UPDATE_NOT_CHECKED, UpdateInfo("0.1.0").describe())
        assertEquals(Strings.UPDATE_LATEST, UpdateInfo("0.1.0", checkedMs = 1).describe())
        assertEquals(Strings.updateAvailable("0.2.0"), known.describe())
        assertEquals(Strings.updateProblem(UpdateProblem.NETWORK), known.copy(problem = UpdateProblem.NETWORK).describe())
        // The problem of an earlier try is old news while the next one runs.
        val again = known.copy(problem = UpdateProblem.NETWORK, phase = UpdatePhase.DOWNLOADING, progress = 45)
        assertEquals(Strings.updateDownloading(45), again.describe())
        assertFalse(again.isIdle)
        for (phase in UpdatePhase.entries - UpdatePhase.IDLE) assertNotNull(known.copy(phase = phase).activity())
        val problems = UpdateProblem.entries.map { Strings.updateProblem(it) }
        assertEquals(problems.size, problems.toSet().size)
    }

    @Test
    fun theUpdateWarnsAboutWhatComesNext() {
        val known = UpdateInfo(installed = "0.1.0", available = "0.2.0")
        assertEquals(Strings.UPDATE_HINT, known.hint(tunnelActive = false))
        assertEquals(Strings.UPDATE_HINT_TUNNEL, known.hint(tunnelActive = true))
        assertEquals(Strings.UPDATE_HINT_PAGE, known.copy(canInstall = false).hint(tunnelActive = true))
        // The tunnel would not come up again: no such promise, whoever installs it.
        for (canInstall in listOf(true, false)) for (tunnelActive in listOf(true, false)) {
            val hint = known.copy(serversFirst = true, canInstall = canInstall).hint(tunnelActive)
            assertEquals(Strings.UPDATE_HINT_SERVERS, hint)
        }
    }

    @Test
    fun theSwitchSaysWhatItDoesAsItStands() {
        val on = UpdateInfo(installed = "0.1.0")
        assertEquals(Strings.UPDATE_AUTO_HINT, on.automaticHint())
        assertEquals(Strings.UPDATE_NOTIFY_HINT, on.copy(canInstall = false).automaticHint())
        assertEquals(Strings.UPDATE_OFF_HINT, on.copy(automatic = false).automaticHint())
        assertEquals(Strings.UPDATE_OFF_HINT, on.copy(automatic = false, canInstall = false).automaticHint())
    }
}

class StorageTest {
    @Test
    fun fileStoreKeepsKeysSealedAndReloads() = runTest {
        val codec = FakeCodec()
        val blobs = MemoryBlobStorage()
        val store = FileTunnelStore(blobs, XorCipher(), codec)
        val profile = codec.parseProfile("Дом", codec.sampleText())
        val keyHex = profile.privateKey.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        val entry = store.create(profile)
        profile.wipe()

        val sealed = assertNotNull(blobs.files["${entry.id}.profile"]).decodeToString()
        assertFalse(sealed.contains(keyHex), "private key must not be stored in the clear")
        assertFalse(blobs.files.getValue("tunnels.json").decodeToString().contains(keyHex))

        val reopened = FileTunnelStore(blobs, XorCipher(), codec)
        assertEquals(listOf(entry), reopened.tunnels.value)
        val loaded = reopened.load(entry.id)
        assertEquals(keyHex, loaded.privateKey.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') })
        loaded.wipe()
        assertContentEquals(ByteArray(32), loaded.privateKey)
    }

    @Test
    fun fileStoreRejectsDuplicateNamesAndDeletes() = runTest {
        val codec = FakeCodec()
        val blobs = MemoryBlobStorage()
        val store = FileTunnelStore(blobs, XorCipher(), codec)
        val a = store.create(codec.parseProfile("A", codec.sampleText()))
        val b = store.create(codec.parseProfile("B", codec.sampleText()))
        assertIs<StoreError.DuplicateName>(runCatching { store.create(codec.parseProfile("A", codec.sampleText())) }.exceptionOrNull())
        assertIs<StoreError.DuplicateName>(runCatching { store.update(b.id, codec.parseProfile("A", codec.sampleText())) }.exceptionOrNull())
        store.delete(a.id)
        assertEquals(listOf("B"), store.tunnels.value.map { it.name })
        assertNull(blobs.files["${a.id}.profile"])
    }

    @Test
    fun settingsSurviveRestart() = runTest {
        val blobs = MemoryBlobStorage()
        val first = JsonSettingsStore(blobs)
        first.update { it.copy(theme = ThemeMode.DARK, autoTunnel = it.autoTunnel.copy(enabled = true, trustedWifi = listOf("Home"))) }
        val second = JsonSettingsStore(blobs)
        assertEquals(ThemeMode.DARK, second.settings.value.theme)
        assertEquals(listOf("Home"), second.settings.value.autoTunnel.trustedWifi)
    }

    @Test
    fun brokenSettingsFileFallsBackToDefaultsAndIsKept() = runTest {
        val blobs = MemoryBlobStorage()
        blobs.write("settings.json", "{not json".encodeToByteArray())
        val store = JsonSettingsStore(blobs)
        assertEquals(AppSettings(), store.settings.value)
        store.update { it.copy(theme = ThemeMode.DARK) }
        assertEquals("{not json", blobs.files["settings.json.broken"]?.decodeToString())
    }

    @Test
    fun brokenIndexIsKeptBeforeItIsReplaced() = runTest {
        val codec = FakeCodec()
        val blobs = MemoryBlobStorage()
        blobs.write("tunnels.json", "[{broken".encodeToByteArray())
        val store = FileTunnelStore(blobs, XorCipher(), codec)
        assertEquals(emptyList(), store.tunnels.value)
        store.create(codec.parseProfile("A", codec.sampleText()))
        assertEquals("[{broken", blobs.files["tunnels.json.broken"]?.decodeToString())
        assertEquals(listOf("A"), FileTunnelStore(blobs, XorCipher(), codec).tunnels.value.map { it.name })
    }

    @Test
    fun prefsMapToEngineSettings() {
        val prefs = AutoTunnelPrefs(enabled = true, wifiStopDelaySeconds = 3, defaultTunnel = "a", wifiTunnel = "a")
        val settings = prefs.toSettings()
        assertEquals(3_000L, settings.wifiStopDelayMillis)
        assertEquals("a", settings.defaultTunnel)
        val forgotten = prefs.forget("a")
        assertNull(forgotten.defaultTunnel)
        assertNull(forgotten.wifiTunnel)
    }

    @Test
    fun formatting() {
        assertEquals("512 Б", formatBytes(512))
        assertEquals("1,5 КБ", formatBytes(1536))
        assertEquals("46,0 МБ", formatBytes(48_234_496))
        assertEquals("30 с назад", formatAgo(1_000L, 31_000L))
        assertEquals("2 мин назад", formatAgo(0L, 150_000L))
        assertEquals(Strings.NEVER, formatAgo(null, 0L))
        val x25519 = "S3rv3rPubl1cK3yBase64AAAAAAAAAAAAAAAAAAAAAAA="
        assertEquals(x25519, shortKey(x25519))
        val mlKem = "A".repeat(16) + "B".repeat(1556) + "C".repeat(7) + "="
        assertEquals("AAAAAAAAAAAAAAAA…CCCCCCC=", shortKey(mlKem))
    }
}
