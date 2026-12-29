package io.github.asofwar.protocolalpha.ui

import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalSource
import io.github.asofwar.protocolalpha.tunnel.api.Padding
import io.github.asofwar.protocolalpha.tunnel.api.PeerProfile
import io.github.asofwar.protocolalpha.tunnel.api.ProfileCodec
import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.tunnel.api.TransportMode
import io.github.asofwar.protocolalpha.tunnel.api.TunnelBackend
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.tunnel.api.TunnelStats
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** Non-secret view of a stored profile for the detail screen. */
data class ProfileView(
    val name: String,
    val publicKey: String,
    val addresses: List<String>,
    val dns: List<String>,
    val mtu: Int?,
    val padding: Padding?,
    val serverKey: String,
    val endpoint: String?,
    val httpsEndpoint: String?,
    val transport: TransportMode?,
    val allowedIps: List<String>,
    val keepalive: Int?,
    val hasPsk: Boolean,
    val includedApps: List<String>,
    val excludedApps: List<String>,
    /** This device's ML-KEM-768 public key, or null when the tunnel has none. */
    val pqPublicKey: String? = null,
    /** The server's ML-KEM-768 public key, or null. */
    val serverPqKey: String? = null,
) {
    /** True when both ML-KEM keys are set, so the handshake is v0.2 (SPEC.md §4.7). */
    val postQuantum: Boolean get() = pqPublicKey != null && serverPqKey != null
}

/** Text fields of the tunnel editor; lists are comma-separated as typed. */
data class TunnelDraft(
    val name: String = "",
    val addresses: String = "",
    val dns: String = "",
    val mtu: String = "",
    val padding: Padding? = null,
    val serverKey: String = "",
    val endpoint: String = "",
    val httpsEndpoint: String = "",
    val transport: TransportMode? = null,
    val allowedIps: String = "0.0.0.0/0, ::/0",
    val keepalive: String = "",
    /** The server's ML-KEM-768 public key (base64), empty for none. */
    val serverPqKey: String = "",
)

/**
 * Keys of the tunnel being edited. They never enter [TunnelDraft] (plain strings
 * cannot be wiped); [close] wipes them when the editor goes away.
 */
class EditorSession internal constructor(
    /** Tunnel being edited, or null for a new one. */
    val id: String?,
    /** Fields as loaded. */
    val initial: TunnelDraft,
    private var privateKey: ByteArray,
    publicKey: String,
    private var psk: ByteArray?,
    private val httpsPath: String?,
    private val httpsCaDer: String?,
    private val includedApps: List<String>,
    private val excludedApps: List<String>,
    private val codec: ProfileCodec,
    /** This device's ML-KEM-768 seed (SPEC.md §3, §4.7), or null for none. */
    private var pqPrivateKey: ByteArray? = null,
    pqPublicKey: String? = null,
) {
    private val publicKeyState = MutableStateFlow(publicKey)
    private val hasPskState = MutableStateFlow(psk != null)
    private val pqPublicKeyState = MutableStateFlow(pqPublicKey)

    /** Public key of the current private key. */
    val publicKey: StateFlow<String> = publicKeyState.asStateFlow()

    /** ML-KEM-768 public key of the current seed, or null when there is none. */
    val pqPublicKey: StateFlow<String?> = pqPublicKeyState.asStateFlow()

    /** True while a pre-shared key is set. */
    val hasPsk: StateFlow<Boolean> = hasPskState.asStateFlow()

    /**
     * Replaces the key pair with a fresh one from the system CSPRNG. False,
     * with the old keys kept, when the codec fails (on desktop it is the
     * service, which may be gone).
     */
    fun regenerateKeys(): Boolean {
        val pair = try {
            codec.generateKeyPair()
        } catch (e: Exception) {
            return false
        }
        privateKey.fill(0)
        privateKey = pair.privateKey
        publicKeyState.value = pair.publicKey
        return true
    }

    /**
     * Replaces (or adds) the ML-KEM-768 key pair with a fresh one from the
     * system CSPRNG. False, with the old keys kept, when the codec fails.
     */
    fun generatePqKeys(): Boolean {
        val pair = try {
            codec.generatePqKeyPair()
        } catch (e: Exception) {
            return false
        }
        pqPrivateKey?.fill(0)
        pqPrivateKey = pair.privateKey
        pqPublicKeyState.value = pair.publicKey
        return true
    }

    /**
     * Drops the ML-KEM-768 key pair: the tunnel falls back to handshake v0.1,
     * which a server that knows this device's ML-KEM key refuses (SPEC.md §4.7).
     */
    fun removePqKeys() {
        pqPrivateKey?.fill(0)
        pqPrivateKey = null
        pqPublicKeyState.value = null
    }

    /** Drops the pre-shared key. */
    fun removePsk() {
        psk?.fill(0)
        psk = null
        hasPskState.value = false
    }

    /**
     * Builds and checks the profile through the Rust rules (a round trip through
     * [ProfileCodec]). The caller wipes the result. Throws [ProfileError].
     */
    internal fun buildProfile(draft: TunnelDraft): TunnelProfile {
        // Everything that can throw runs before the keys are copied, so no copy
        // is left behind unwiped.
        val name = draft.name.trim()
        if (name.isEmpty()) throw ProfileError(Strings.NAME)
        val mtu = parseOptionalInt(draft.mtu, Strings.MTU)
        val keepalive = parseOptionalInt(draft.keepalive, Strings.KEEPALIVE)
        // A long key is often pasted with line breaks; base64 has no whitespace.
        val serverPqKey = draft.serverPqKey.filterNot { it.isWhitespace() }.ifEmpty { null }
        if (serverPqKey != null && pqPrivateKey == null) throw ProfileError(Strings.PQ_NEEDS_OWN_KEY)
        val httpsEndpoint = draft.httpsEndpoint.trim().ifEmpty { null }
        // Never transfer the imported trust anchor or silently fall back to public roots.
        if (httpsCaDer != null && httpsEndpoint != initial.httpsEndpoint) {
            throw ProfileError(Strings.HTTPS_CA_ADDRESS)
        }
        val raw = TunnelProfile(
            name = name,
            privateKey = privateKey.copyOf(),
            addresses = splitList(draft.addresses),
            dns = splitList(draft.dns),
            mtu = mtu,
            padding = draft.padding,
            peer = PeerProfile(
                publicKey = draft.serverKey.trim(),
                psk = psk?.copyOf(),
                endpoint = draft.endpoint.trim().ifEmpty { null },
                httpsEndpoint = httpsEndpoint,
                httpsPath = httpsPath,
                httpsCaDer = httpsCaDer,
                transport = draft.transport,
                allowedIps = splitList(draft.allowedIps),
                keepalive = keepalive,
                pqPublicKey = serverPqKey,
            ),
            includedApps = includedApps,
            excludedApps = excludedApps,
            pqPrivateKey = pqPrivateKey?.copyOf(),
        )
        try {
            return codec.parseProfile(raw.name, codec.toToml(raw))
        } finally {
            raw.wipe()
        }
    }

    /** Wipes the keys held by the editor. */
    fun close() {
        privateKey.fill(0)
        psk?.fill(0)
        pqPrivateKey?.fill(0)
    }

    private fun parseOptionalInt(text: String, field: String): Int? {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return null
        return trimmed.toIntOrNull() ?: throw ProfileError(field)
    }
}

/** Splits a comma or whitespace separated list, dropping empty items. */
internal fun splitList(text: String): List<String> =
    text.split(',', ' ', '\n', '\t').map { it.trim() }.filter { it.isNotEmpty() }

/**
 * State and actions behind the shared screens. Platform apps create one per
 * process and hand it to [AlphaApp]. Long work runs in [scope]; results and errors
 * reach the user through [messages].
 */
class AppController(
    private val scope: CoroutineScope,
    /** Stored tunnels. */
    val store: TunnelStore,
    /** Runs the tunnel. */
    val backend: TunnelBackend,
    /** Keys and profile text, backed by the Rust core. */
    val codec: ProfileCodec,
    private val settingsStore: SettingsStore,
    /** Platform services. */
    val platform: PlatformServices,
) {
    private val stack = MutableStateFlow<List<Screen>>(listOf(Screen.Tunnels))
    private val messageFlow = MutableSharedFlow<String>(extraBufferCapacity = 16)

    /** Stored tunnels in list order. */
    val tunnels: StateFlow<List<TunnelEntry>> get() = store.tunnels

    /** State of the tunnel backend. */
    val tunnelState: StateFlow<TunnelState> get() = backend.state

    /** App settings. */
    val settings: StateFlow<AppSettings> get() = settingsStore.settings

    /** The connection journal, or null when the backend keeps none. */
    val journal: JournalSource? get() = backend as? JournalSource

    /** Navigation stack; the last screen is shown. */
    val backStack: StateFlow<List<Screen>> = stack.asStateFlow()

    /** Short messages for a snackbar. */
    val messages: SharedFlow<String> = messageFlow.asSharedFlow()

    // Navigation

    /** Shows a tab of the bottom bar and forgets deeper screens. */
    fun selectTab(tab: Screen) {
        stack.value = listOf(tab)
    }

    /** Opens [screen] on top of the current one. */
    fun open(screen: Screen) {
        stack.value = stack.value + screen
    }

    /** Goes back one screen; false when already at the start (let the OS close the app). */
    fun back(): Boolean {
        val current = stack.value
        return when {
            current.size > 1 -> {
                stack.value = current.dropLast(1)
                true
            }
            current.last() != Screen.Tunnels -> {
                stack.value = listOf(Screen.Tunnels)
                true
            }
            else -> false
        }
    }

    // Tunnels

    /** Starts or stops tunnel [id] by hand. */
    fun setTunnelEnabled(id: String, enabled: Boolean) {
        scope.launch {
            if (!enabled) {
                backend.stop()
                platform.onManualToggle(null)
                return@launch
            }
            if (!platform.prepareVpn()) {
                say(Strings.MSG_VPN_DENIED)
                return@launch
            }
            val profile = runOrSay { store.load(id) } ?: return@launch
            try {
                backend.start(profile)
            } finally {
                profile.wipe()
            }
            settingsStore.update { it.copy(lastTunnelId = id) }
            platform.onManualToggle(id)
        }
    }

    /** Current counters of the backend. */
    fun stats(): TunnelStats = backend.stats()

    /** Parses [text] as a profile and stores it under a free name based on [suggestedName]. */
    suspend fun importProfile(text: String, suggestedName: String): TunnelEntry? {
        val name = freeName(suggestedName)
        val profile = runOrSay { codec.parseProfile(name, text) } ?: return null
        return try {
            runOrSay { store.create(profile) }?.also { say(Strings.MSG_IMPORTED) }
        } finally {
            profile.wipe()
        }
    }

    /** Imports a profile file the user picks. */
    fun importFromFile() {
        scope.launch {
            val file = platform.pickProfileFile() ?: return@launch
            importProfile(file.text, nameFromFile(file.name))
        }
    }

    /** Imports a profile from the clipboard. */
    fun importFromClipboard() {
        scope.launch {
            val text = platform.readClipboardText()
            if (text.isNullOrBlank()) say(Strings.MSG_CLIPBOARD_EMPTY) else importProfile(text, DEFAULT_NAME)
        }
    }

    /** Imports a profile from a QR code. */
    fun importFromQr() {
        scope.launch {
            val text = platform.scanQrCode() ?: return@launch
            importProfile(text, DEFAULT_NAME)
        }
    }

    /** Non-secret view of tunnel [id], or null when it cannot be read. */
    suspend fun describe(id: String): ProfileView? {
        val profile = runOrSay { store.load(id) } ?: return null
        try {
            // On desktop the codec is the service, which may be gone: every
            // codec call goes through runOrSay like the store's.
            val publicKey = runOrSay { codec.publicKeyOf(profile.privateKey) } ?: return null
            val pqPublicKey = profile.pqPrivateKey?.let { seed -> runOrSay { codec.pqPublicKeyOf(seed) } ?: return null }
            return ProfileView(
                name = profile.name,
                publicKey = publicKey,
                addresses = profile.addresses,
                dns = profile.dns,
                mtu = profile.mtu,
                padding = profile.padding,
                serverKey = profile.peer.publicKey,
                endpoint = profile.peer.endpoint,
                httpsEndpoint = profile.peer.httpsEndpoint,
                transport = profile.peer.transport,
                allowedIps = profile.peer.allowedIps,
                keepalive = profile.peer.keepalive,
                hasPsk = profile.peer.psk != null,
                includedApps = profile.includedApps,
                excludedApps = profile.excludedApps,
                pqPublicKey = pqPublicKey,
                serverPqKey = profile.peer.pqPublicKey,
            )
        } finally {
            profile.wipe()
        }
    }

    /**
     * Starts editing tunnel [id], or a new tunnel with fresh keys when null. A new
     * tunnel gets an ML-KEM-768 key pair too, so that it is post-quantum as soon
     * as the server's ML-KEM key is filled in (SPEC.md §4.7).
     */
    suspend fun openEditor(id: String?): EditorSession? {
        if (id == null) {
            val pair = runOrSay { codec.generateKeyPair() } ?: return null
            val session = EditorSession(
                id = null,
                initial = TunnelDraft(name = freeName(DEFAULT_NAME)),
                privateKey = pair.privateKey,
                publicKey = pair.publicKey,
                psk = null,
                httpsPath = null,
                httpsCaDer = null,
                includedApps = emptyList(),
                excludedApps = emptyList(),
                codec = codec,
            )
            // Without it the tunnel stays classic and the editor offers to add one.
            session.generatePqKeys()
            return session
        }
        val profile = runOrSay { store.load(id) } ?: return null
        try {
            val publicKey = runOrSay { codec.publicKeyOf(profile.privateKey) } ?: return null
            val pqPublicKey = profile.pqPrivateKey?.let { seed -> runOrSay { codec.pqPublicKeyOf(seed) } ?: return null }
            return EditorSession(
                id = id,
                initial = TunnelDraft(
                    name = profile.name,
                    addresses = profile.addresses.joinToString(", "),
                    dns = profile.dns.joinToString(", "),
                    mtu = profile.mtu?.toString() ?: "",
                    padding = profile.padding,
                    serverKey = profile.peer.publicKey,
                    endpoint = profile.peer.endpoint ?: "",
                    httpsEndpoint = profile.peer.httpsEndpoint ?: "",
                    transport = profile.peer.transport,
                    allowedIps = profile.peer.allowedIps.joinToString(", "),
                    keepalive = profile.peer.keepalive?.toString() ?: "",
                    serverPqKey = profile.peer.pqPublicKey ?: "",
                ),
                privateKey = profile.privateKey.copyOf(),
                publicKey = publicKey,
                psk = profile.peer.psk?.copyOf(),
                httpsPath = profile.peer.httpsPath,
                httpsCaDer = profile.peer.httpsCaDer,
                includedApps = profile.includedApps,
                excludedApps = profile.excludedApps,
                codec = codec,
                pqPrivateKey = profile.pqPrivateKey?.copyOf(),
                pqPublicKey = pqPublicKey,
            )
        } finally {
            profile.wipe()
        }
    }

    /**
     * Checks and stores the editor's tunnel. A running tunnel restarts with the new
     * settings. Returns true on success; errors go to [messages].
     */
    suspend fun saveEditor(session: EditorSession, draft: TunnelDraft): Boolean {
        val oldName = session.id?.let { id -> tunnels.value.firstOrNull { it.id == id }?.name }
        val profile = runOrSay { session.buildProfile(draft) } ?: return false
        try {
            val entry = runOrSay {
                if (session.id == null) store.create(profile) else store.update(session.id, profile)
            } ?: return false
            val state = backend.state.value
            if (oldName != null && state.isActive && state.tunnelName == oldName) backend.start(profile)
            say(Strings.MSG_SAVED)
            if (session.id == null) {
                stack.value = stack.value.dropLast(1) + Screen.TunnelDetail(entry.id)
            } else {
                back()
            }
            return true
        } finally {
            profile.wipe()
        }
    }

    /** Deletes tunnel [id], stopping it first if it runs. */
    fun deleteTunnel(id: String) {
        scope.launch {
            val entry = tunnels.value.firstOrNull { it.id == id } ?: return@launch
            val state = backend.state.value
            if (state.isActive && state.tunnelName == entry.name) backend.stop()
            runOrSay { store.delete(id) } ?: return@launch
            settingsStore.update { s ->
                s.copy(autoTunnel = s.autoTunnel.forget(id), lastTunnelId = s.lastTunnelId.takeUnless { it == id })
            }
            platform.onSettingsChanged(settings.value)
            stack.value = listOf(Screen.Tunnels)
            say(Strings.MSG_DELETED)
        }
    }

    /** Saves tunnel [id] to a file the user picks (the file holds the private key). */
    fun exportTunnel(id: String) {
        scope.launch {
            val profile = runOrSay { store.load(id) } ?: return@launch
            val text = try {
                runOrSay { codec.toToml(profile) }
            } finally {
                profile.wipe()
            } ?: return@launch
            if (runOrSay { platform.saveProfileFile("${profile.name}.toml", text) } == true) say(Strings.MSG_EXPORTED)
        }
    }

    /**
     * Shows tunnel [id] as a QR code for another device to scan (the code holds
     * the private key, as the exported file does).
     */
    fun showTunnelQr(id: String) {
        scope.launch {
            val profile = runOrSay { store.load(id) } ?: return@launch
            val text = try {
                runOrSay { codec.toToml(profile) }
            } finally {
                profile.wipe()
            } ?: return@launch
            if (!platform.showQrCode(profile.name, text)) say(Strings.MSG_QR_TOO_LARGE)
        }
    }

    /** Sets the Wi-Fi entries that pick tunnel [id] in auto-tunneling. */
    fun setWifiEntries(id: String, entries: List<String>) {
        scope.launch {
            runOrSay { store.setWifiEntries(id, entries) } ?: return@launch
            platform.onSettingsChanged(settings.value)
        }
    }

    /** Sets which apps use tunnel [id] (Android). Only one of the lists may be non-empty. */
    suspend fun setApps(id: String, included: List<String>, excluded: List<String>): Boolean {
        val profile = runOrSay { store.load(id) } ?: return false
        val updated = profile.copy(includedApps = included, excludedApps = excluded)
        profile.wipe()
        try {
            runOrSay { store.update(id, updated) } ?: return false
            val state = backend.state.value
            if (state.isActive && state.tunnelName == updated.name) backend.start(updated)
            say(Strings.MSG_SAVED)
            return true
        } finally {
            updated.wipe()
        }
    }

    // Connection journal

    /** Copies [entries] as text. */
    fun copyJournal(entries: List<JournalEntry>) = copyText(journalText(entries, platform.appVersion))

    internal fun copyDiagnostic(row: DiagnosticRow) = copyText(row.text())

    internal fun copyDiagnostics(rows: List<DiagnosticRow>) = copyText(diagnosticText(rows, platform.appVersion))

    private fun copyText(text: String) {
        val copied = platform.copyToClipboard(text, sensitive = false)
        say(if (copied) Strings.COPIED else Strings.MSG_FAILED)
    }

    /** Saves [entries] as text to a file the user picks. */
    fun saveJournal(entries: List<JournalEntry>) = saveText(JOURNAL_FILE, journalText(entries, platform.appVersion))

    internal fun saveDiagnostics(rows: List<DiagnosticRow>) =
        saveText("protocol-alpha-diagnostics.txt", diagnosticText(rows, platform.appVersion))

    private fun saveText(name: String, text: String) {
        scope.launch {
            if (runOrSay { platform.saveJournalFile(name, text) } == true) say(Strings.MSG_JOURNAL_SAVED)
        }
    }

    // Settings

    /** Trusts a literal observed name. Optionally enables automatic use outside trusted Wi-Fi. */
    fun rememberWifi(name: String, enableAway: Boolean) {
        scope.launch {
            fun current() = name.isNotBlank() && platform.wifiAccess.value == WifiAccess.GRANTED &&
                platform.currentWifiName.value == name
            if (!current()) {
                say(Strings.AUTO_WIFI_CHANGED)
                return@launch
            }
            if (enableAway && !platform.prepareVpn()) {
                say(Strings.MSG_VPN_DENIED)
                return@launch
            }
            // Consent can take time. Recheck the network and the available profiles at commit.
            var saved = false
            settingsStore.update { old ->
                if (!current() || (enableAway && tunnels.value.isEmpty())) return@update old
                val prefs = old.autoTunnel
                val exact = (prefs.exactWifi + name).distinct()
                saved = true
                if (!enableAway) return@update old.copy(autoTunnel = prefs.copy(exactWifi = exact))
                val ids = tunnels.value.map { it.id }
                old.copy(
                    autoTunnel = prefs.copy(
                        enabled = true,
                        onWifi = true,
                        onMobile = prefs.onMobile || platform.traits.hasMobileData,
                        exactWifi = exact,
                        defaultTunnel = listOfNotNull(prefs.defaultTunnel, old.lastTunnelId).firstOrNull { it in ids }
                            ?: ids.first(),
                    ),
                )
            }
            if (saved) platform.onSettingsChanged(settings.value) else say(Strings.AUTO_WIFI_CHANGED)
        }
    }

    /** Changes auto-tunneling preferences. */
    fun updateAutoTunnel(transform: (AutoTunnelPrefs) -> AutoTunnelPrefs) {
        updateSettings { it.copy(autoTunnel = transform(it.autoTunnel)) }
    }

    /** Changes app settings. */
    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        scope.launch {
            settingsStore.update(transform)
            platform.onSettingsChanged(settings.value)
        }
    }

    // Updates

    /** What is known about new versions of the app; null when the screens should not mention them. */
    val update: StateFlow<UpdateInfo?> = platform.updater?.info ?: MutableStateFlow(null)

    /** Looks for a new version. */
    fun checkForUpdate() = withUpdater { it.check() }

    /** Installs the new version; the app closes for it. */
    fun installUpdate() = withUpdater { it.install() }

    /** Opens the page of the new version. */
    fun openUpdatePage() = withUpdater { it.openPage() }

    /** Turns updates that nobody asked for on or off. */
    fun setAutomaticUpdates(on: Boolean) = withUpdater { it.setAutomatic(on) }

    private fun withUpdater(block: suspend (Updater) -> Unit) {
        val updater = platform.updater ?: return
        scope.launch { runOrSay { block(updater) } }
    }

    // Helpers

    private fun say(message: String) {
        messageFlow.tryEmit(message)
    }

    /** Runs [block]; on a known failure tells the user and returns null. */
    private suspend fun <T> runOrSay(block: suspend () -> T): T? = try {
        block()
    } catch (e: ProfileError) {
        say("${Strings.MSG_BAD_PROFILE}: ${e.message}")
        null
    } catch (e: StoreError.DuplicateName) {
        say(Strings.MSG_DUPLICATE)
        null
    } catch (e: StoreError.NotFound) {
        say(Strings.MSG_FAILED)
        null
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        // Unknown failures (I/O, a damaged file): say so without details, which
        // could carry secrets (CLAUDE.md §6.6).
        say(Strings.MSG_FAILED)
        null
    }

    /** [base], or [base] with the smallest number that makes it unique. */
    internal fun freeName(base: String): String {
        val clean = base.trim().ifEmpty { DEFAULT_NAME }.take(MAX_NAME)
        val taken = tunnels.value.map { it.name }.toSet()
        if (clean !in taken) return clean
        var n = 2
        while ("$clean $n" in taken) n++
        return "$clean $n"
    }

    private fun nameFromFile(file: String): String =
        file.substringAfterLast('/').substringAfterLast('\\').substringBeforeLast('.').ifEmpty { DEFAULT_NAME }

    private companion object {
        const val DEFAULT_NAME = "Туннель"
        const val MAX_NAME = 64
        const val JOURNAL_FILE = "protocol-alpha-journal.txt"
    }
}
