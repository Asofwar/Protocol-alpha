package io.github.asofwar.protocolalpha.ui

import io.github.asofwar.protocolalpha.tunnel.api.ExitChecker
import io.github.asofwar.protocolalpha.tunnel.api.ExitInfo
import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalException
import io.github.asofwar.protocolalpha.tunnel.api.JournalPage
import io.github.asofwar.protocolalpha.tunnel.api.JournalSource
import io.github.asofwar.protocolalpha.tunnel.api.KEY_LEN
import io.github.asofwar.protocolalpha.tunnel.api.PQ_SEED_LEN
import io.github.asofwar.protocolalpha.tunnel.api.KeyPair
import io.github.asofwar.protocolalpha.tunnel.api.Padding
import io.github.asofwar.protocolalpha.tunnel.api.PeerProfile
import io.github.asofwar.protocolalpha.tunnel.api.ProfileCodec
import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TransportMode
import io.github.asofwar.protocolalpha.tunnel.api.TunnelBackend
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.tunnel.api.TunnelStats
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlin.random.Random

/**
 * Stand-in for the Rust codec: a line format `key = value` with hex keys. It
 * checks the same required fields as the real one, which is enough to drive the
 * screens; the real rules are tested in Rust.
 */
class FakeCodec(private val random: Random = Random(7)) : ProfileCodec {
    /** When true, key and export calls fail like a desktop service that went away. */
    var gone = false

    private fun checkAlive() {
        if (gone) throw IllegalStateException("the service is not connected")
    }

    override fun generateKeyPair(): KeyPair {
        checkAlive()
        val private = random.nextBytes(KEY_LEN)
        return KeyPair(private, publicKeyOf(private))
    }

    override fun publicKeyOf(privateKey: ByteArray): String {
        checkAlive()
        if (privateKey.size != KEY_LEN) throw ProfileError("private_key")
        // Looks like base64 of 32 bytes; not real X25519.
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        return (0 until 43).joinToString("") { i -> alphabet[(privateKey[i % KEY_LEN].toInt() + i * 7) and 63].toString() } + "="
    }

    override fun generatePqKeyPair(): KeyPair {
        checkAlive()
        val seed = random.nextBytes(PQ_SEED_LEN)
        return KeyPair(seed, pqPublicKeyOf(seed))
    }

    override fun pqPublicKeyOf(pqPrivateKey: ByteArray): String {
        checkAlive()
        if (pqPrivateKey.size != PQ_SEED_LEN) throw ProfileError("pq_private_key")
        // As long as base64 of a 1184-byte ML-KEM-768 key; not real ML-KEM.
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        return (0 until 1579).joinToString("") { i -> alphabet[(pqPrivateKey[i % PQ_SEED_LEN].toInt() + i * 5) and 63].toString() } + "="
    }

    override fun parseProfile(name: String, toml: String): TunnelProfile {
        val fields = toml.lines().mapNotNull { line ->
            val i = line.indexOf('=')
            if (i <= 0) null else line.substring(0, i).trim() to line.substring(i + 1).trim()
        }.toMap()
        fun list(key: String) = fields[key].orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }
        fun opt(key: String) = fields[key]?.takeIf { it.isNotEmpty() }
        val privateKey = hex(fields["private_key"] ?: throw ProfileError("private_key"))
        if (privateKey.size != KEY_LEN) throw ProfileError("private_key")
        val addresses = list("address").ifEmpty { throw ProfileError("address") }
        val publicKey = opt("public_key") ?: throw ProfileError("public_key")
        val endpoint = opt("endpoint")
        val httpsEndpoint = opt("https_endpoint")
        if (endpoint == null && httpsEndpoint == null) throw ProfileError("endpoint")
        val allowed = list("allowed_ips").ifEmpty { throw ProfileError("allowed_ips") }
        // Same rule as alpha_cli::profile: the server's ML-KEM key needs the device's own.
        if (opt("pq_public_key") != null && opt("pq_private_key") == null) throw ProfileError("peer.pq_public_key")
        return TunnelProfile(
            name = name,
            privateKey = privateKey,
            addresses = addresses,
            dns = list("dns"),
            mtu = opt("mtu")?.toIntOrNull(),
            padding = opt("padding")?.let { Padding.valueOf(it) },
            peer = PeerProfile(
                publicKey = publicKey,
                psk = opt("psk")?.let { hex(it) },
                endpoint = endpoint,
                httpsEndpoint = httpsEndpoint,
                httpsPath = opt("https_path"),
                httpsCaDer = opt("https_ca_der"),
                transport = opt("transport")?.let { TransportMode.valueOf(it) },
                allowedIps = allowed,
                keepalive = opt("keepalive")?.toIntOrNull(),
                pqPublicKey = opt("pq_public_key"),
            ),
            includedApps = list("included_apps"),
            excludedApps = list("excluded_apps"),
            pqPrivateKey = opt("pq_private_key")?.let { hex(it) },
        )
    }

    override fun toToml(profile: TunnelProfile): String = buildString {
        checkAlive()
        appendLine("private_key = ${hex(profile.privateKey)}")
        appendLine("address = ${profile.addresses.joinToString(",")}")
        appendLine("dns = ${profile.dns.joinToString(",")}")
        appendLine("mtu = ${profile.mtu ?: ""}")
        appendLine("padding = ${profile.padding ?: ""}")
        appendLine("public_key = ${profile.peer.publicKey}")
        appendLine("psk = ${profile.peer.psk?.let { hex(it) } ?: ""}")
        appendLine("endpoint = ${profile.peer.endpoint ?: ""}")
        appendLine("https_endpoint = ${profile.peer.httpsEndpoint ?: ""}")
        appendLine("https_path = ${profile.peer.httpsPath ?: ""}")
        profile.peer.httpsCaDer?.let { appendLine("https_ca_der = $it") }
        appendLine("transport = ${profile.peer.transport ?: ""}")
        appendLine("allowed_ips = ${profile.peer.allowedIps.joinToString(",")}")
        appendLine("keepalive = ${profile.peer.keepalive ?: ""}")
        appendLine("included_apps = ${profile.includedApps.joinToString(",")}")
        appendLine("excluded_apps = ${profile.excludedApps.joinToString(",")}")
        appendLine("pq_private_key = ${profile.pqPrivateKey?.let { hex(it) } ?: ""}")
        appendLine("pq_public_key = ${profile.peer.pqPublicKey ?: ""}")
    }

    /** A valid profile text for imports; with [pq], with ML-KEM keys on both sides. */
    fun sampleText(endpoint: String = "203.0.113.10:51820", https: String? = null, pq: Boolean = false): String {
        val pair = generateKeyPair()
        val own = if (pq) generatePqKeyPair() else null
        val server = if (pq) generatePqKeyPair() else null
        val text = toToml(
            TunnelProfile(
                name = "",
                privateKey = pair.privateKey,
                addresses = listOf("10.77.0.2/32"),
                dns = listOf("10.77.0.1"),
                peer = PeerProfile(
                    publicKey = "S3rv3rPubl1cK3yBase64AAAAAAAAAAAAAAAAAAAAAAA=",
                    endpoint = endpoint,
                    httpsEndpoint = https,
                    allowedIps = listOf("0.0.0.0/0", "::/0"),
                    pqPublicKey = server?.publicKey,
                ),
                pqPrivateKey = own?.privateKey,
            ),
        )
        pair.privateKey.fill(0)
        own?.privateKey?.fill(0)
        server?.privateKey?.fill(0)
        return text
    }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

    private fun hex(text: String): ByteArray {
        if (text.length % 2 != 0) throw ProfileError("key")
        return ByteArray(text.length / 2) { i ->
            text.substring(i * 2, i * 2 + 2).toIntOrNull(16)?.toByte() ?: throw ProfileError("key")
        }
    }
}

/** Backend that "connects" at once and remembers what it was asked. */
class FakeBackend : TunnelBackend, ExitChecker, JournalSource {
    /** What the journal holds, the oldest first. */
    var journal: List<JournalEntry> = emptyList()

    /** When set, the journal cannot be read or cleared. */
    var journalError: String? = null

    override suspend fun readJournal(after: Long): JournalPage {
        journalError?.let { throw JournalException(it) }
        return JournalPage(1, 1, journal.firstOrNull()?.seq ?: Long.MAX_VALUE, false, journal)
    }

    override suspend fun clearJournal() {
        journalError?.let { throw JournalException(it) }
        journal = emptyList()
    }

    val exitCalls = mutableListOf<Pair<String, Boolean>>()
    override suspend fun checkExit(name: String, ipv6: Boolean): ExitInfo? {
        exitCalls += name to ipv6
        return if (ipv6) null else ExitInfo("203.0.113.77", "Швеция", 36)
    }

    private val stateFlow = MutableStateFlow<TunnelState>(TunnelState.Down)

    /** Names of started profiles, in order. */
    val started = mutableListOf<String>()

    /** Transport the fake reports once up. */
    var transport: Transport = Transport.UDP

    /** Counters the fake reports while up. */
    var upStats = TunnelStats(rxBytes = 48_234_112, txBytes = 3_481_221, lastHandshakeMs = 1_000_000_000L, transport = Transport.UDP, endpoint = "udp://203.0.113.10:51820")

    override val state: StateFlow<TunnelState> = stateFlow

    override suspend fun start(profile: TunnelProfile) {
        started += profile.name
        stateFlow.value = TunnelState.Up(profile.name, transport)
    }

    override suspend fun stop() {
        stateFlow.value = TunnelState.Down
    }

    override fun stats(): TunnelStats = if (stateFlow.value is TunnelState.Up) upStats.copy(transport = transport) else TunnelStats.EMPTY

    /** Sets the state directly, for screenshots. */
    fun force(state: TunnelState) {
        stateFlow.value = state
    }
}

/** Updater that remembers what it was asked and shows what a test puts into [info]. */
class FakeUpdater(start: UpdateInfo? = UpdateInfo(installed = "0.1.0")) : Updater {
    override val info = MutableStateFlow(start)
    val calls = mutableListOf<String>()

    /** When true, every call fails like a desktop service that went away. */
    var gone = false

    override suspend fun check() = note("check")
    override suspend fun install() = note("install")
    override suspend fun openPage() = note("page")
    override suspend fun setAutomatic(on: Boolean) {
        note("automatic $on")
        info.value = info.value?.copy(automatic = on)
    }

    private fun note(call: String) {
        if (gone) throw IllegalStateException("the service is not connected")
        calls += call
    }
}

/** Platform with switchable traits and canned answers. */
class FakePlatform(
    override val traits: PlatformTraits = ANDROID,
    var now: Long = 1_000_030_000L,
    override val updater: FakeUpdater? = null,
) : PlatformServices {
    var vpnAllowed = true
    var clipboard: String? = null
    var copied: String? = null

    /** Another program holds the clipboard. */
    var clipboardBusy = false

    /** Files cannot be written. */
    var diskFull = false
    var pickedFile: PickedFile? = null
    var qrText: String? = null
    var savedFile: Pair<String, String>? = null
    var shownQr: Pair<String, String>? = null
    var qrFits = true
    val manualToggles = mutableListOf<String?>()
    var lastSettings: AppSettings? = null
    var apps: List<AppInfo> = listOf(
        AppInfo("org.mozilla.firefox", "Firefox"),
        AppInfo("org.telegram.messenger", "Telegram"),
        AppInfo("com.example.bank", "Банк"),
    )

    override val appVersion = "0.1.0-test"
    override val wifiAccess = MutableStateFlow(WifiAccess.GRANTED)
    override val currentWifiName = MutableStateFlow<String?>(null)
    override val autoTunnelNotice = MutableStateFlow<String?>(null)

    override fun nowMillis(): Long = now
    override suspend fun prepareVpn(): Boolean = vpnAllowed
    override suspend fun pickProfileFile(): PickedFile? = pickedFile
    override suspend fun scanQrCode(): String? = qrText
    override fun readClipboardText(): String? = clipboard
    override fun copyToClipboard(text: String, sensitive: Boolean): Boolean {
        if (clipboardBusy) return false
        copied = text
        return true
    }
    override suspend fun saveProfileFile(suggestedName: String, text: String): Boolean {
        if (diskFull) throw IllegalStateException("no space left on device")
        savedFile = suggestedName to text
        return true
    }
    override suspend fun showQrCode(title: String, text: String): Boolean {
        if (!qrFits) return false
        shownQr = title to text
        return true
    }
    override fun openSystemVpnSettings() {}
    override suspend fun listApps(): List<AppInfo> = apps
    override fun requestWifiAccess() {
        wifiAccess.value = WifiAccess.GRANTED
    }
    override fun onManualToggle(tunnelId: String?) {
        manualToggles += tunnelId
    }
    override fun onSettingsChanged(settings: AppSettings) {
        lastSettings = settings
    }

    companion object {
        /** Traits of a phone. */
        val ANDROID = PlatformTraits(
            isAndroid = true,
            hasMobileData = true,
            canScanQr = true,
            supportsSplitTunneling = true,
            reportsCaptivePortal = true,
            supportsStartOnBoot = true,
            hasSystemVpnSettings = true,
            canShowQr = true,
        )

        /** Traits of a computer. */
        val DESKTOP = PlatformTraits(
            isAndroid = false,
            hasMobileData = false,
            canScanQr = false,
            supportsSplitTunneling = false,
            reportsCaptivePortal = false,
            supportsStartOnBoot = false,
            hasSystemVpnSettings = false,
        )
    }
}

/** In-memory files. */
class MemoryBlobStorage : BlobStorage {
    val files = LinkedHashMap<String, ByteArray>()
    override fun read(name: String): ByteArray? = files[name]?.copyOf()
    override fun write(name: String, bytes: ByteArray) {
        files[name] = bytes.copyOf()
    }
    override fun delete(name: String) {
        files.remove(name)
    }
}

/** Reversible stand-in for an AES-GCM cipher: XOR with a fixed pad plus a marker. */
class XorCipher : SecretCipher {
    override fun encrypt(plain: ByteArray): ByteArray = byteArrayOf(0x5a) + ByteArray(plain.size) { i -> (plain[i].toInt() xor 0x3c).toByte() }
    override fun decrypt(sealed: ByteArray): ByteArray {
        require(sealed.isNotEmpty() && sealed[0] == 0x5a.toByte()) { "foreign blob" }
        return ByteArray(sealed.size - 1) { i -> (sealed[i + 1].toInt() xor 0x3c).toByte() }
    }
}
