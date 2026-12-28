package io.github.asofwar.protocolalpha.ui

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** What the platform can do; screens hide what is missing. */
data class PlatformTraits(
    /** Running on Android. */
    val isAndroid: Boolean,
    /** The device can use mobile data, so mobile rules make sense. */
    val hasMobileData: Boolean,
    /** A camera QR scanner is available. */
    val canScanQr: Boolean,
    /** Per-app split tunneling (Android `VpnService`). */
    val supportsSplitTunneling: Boolean,
    /** The OS reports captive portals and unusable Wi-Fi. */
    val reportsCaptivePortal: Boolean,
    /** The app can bring the tunnel back after a reboot or login. */
    val supportsStartOnBoot: Boolean,
    /** The OS has its own VPN settings (always-on VPN, block connections without VPN). */
    val hasSystemVpnSettings: Boolean,
    /** A profile can be shown as a QR code ([PlatformServices.showQrCode]). */
    val canShowQr: Boolean = false,
    /** Wi-Fi rules can match an access point address as well as a network name. */
    val supportsBssid: Boolean = true,
)

/** Whether Wi-Fi names can be read, which auto-tunneling needs. */
enum class WifiAccess {
    /** Names are readable. */
    GRANTED,

    /** A permission is missing (location on Android). */
    NEEDS_PERMISSION,

    /** This device has no Wi-Fi or the OS hides names. */
    UNSUPPORTED,
}

/** A file the user picked for import. */
data class PickedFile(
    /** File name without the directory. */
    val name: String,
    /** Contents as text. */
    val text: String,
)

/** An installed app, for split tunneling. */
data class AppInfo(
    /** Package name (Android application id). */
    val packageName: String,
    /** Name shown to the user. */
    val label: String,
)

/**
 * Platform services the shared screens need. The Android app implements it with
 * activities and system services, the desktop app with file dialogs and the
 * service of `alpha`. Every call is safe from the main thread.
 */
interface PlatformServices {
    /** What this platform supports. */
    val traits: PlatformTraits

    /** Version of the app, for the About section. */
    val appVersion: String

    /** New versions of the app; null where nobody looks for them. */
    val updater: Updater? get() = null

    /** Wall-clock time in milliseconds since the epoch. */
    fun nowMillis(): Long

    /** Asks the OS for permission to run a VPN if needed; false when the user refused. */
    suspend fun prepareVpn(): Boolean

    /** Lets the user pick a profile file; null when cancelled. */
    suspend fun pickProfileFile(): PickedFile?

    /** Scans a QR code with the camera; null when cancelled or unsupported. */
    suspend fun scanQrCode(): String?

    /**
     * Shows [text], a profile with its private key, as a QR code titled
     * [title], on a screen closed to screenshots, for another device to scan.
     * False when the text does not fit in a QR code. Platforms without
     * [PlatformTraits.canShowQr] keep this default.
     */
    suspend fun showQrCode(title: String, text: String): Boolean = false

    /** Text on the clipboard, or null. */
    fun readClipboardText(): String?

    /**
     * Puts [text] on the clipboard. [sensitive] asks the OS not to show it in
     * previews (Android 13+). False if the clipboard is not available.
     */
    fun copyToClipboard(text: String, sensitive: Boolean): Boolean

    /**
     * Lets the user save [text] to a file; false when cancelled. A file that
     * cannot be written throws, or the platform tells the user itself and
     * returns false.
     */
    suspend fun saveProfileFile(suggestedName: String, text: String): Boolean

    /** Lets the user save [text], the connection journal, to a file, like [saveProfileFile]. */
    suspend fun saveJournalFile(suggestedName: String, text: String): Boolean = saveProfileFile(suggestedName, text)

    /** Opens the OS VPN settings (always-on VPN and the kill switch on Android). */
    fun openSystemVpnSettings()

    /** Installed apps that can use the network, sorted by label. */
    suspend fun listApps(): List<AppInfo>

    /** Whether Wi-Fi names are readable. */
    val wifiAccess: StateFlow<WifiAccess>

    /** Asks for the permission that [wifiAccess] lacks. */
    fun requestWifiAccess()

    /** Name of the current Wi-Fi network, when known. */
    val currentWifiName: StateFlow<String?>

    /** What the user should know about auto-tunneling on this device, or null. */
    val autoTunnelNotice: StateFlow<String?> get() = NO_NOTICE

    /**
     * The user started ([tunnelId] set) or stopped (null) a tunnel by hand, so
     * auto-tunneling should hold off until the next network (see `:autotunnel`).
     */
    fun onManualToggle(tunnelId: String?)

    /** Auto-tunneling or start-on-boot settings changed; the platform reapplies them. */
    fun onSettingsChanged(settings: AppSettings)
}

private val NO_NOTICE: StateFlow<String?> = MutableStateFlow(null)
