package io.github.asofwar.protocolalpha.ui

import io.github.asofwar.protocolalpha.autotunnel.AutoTunnelSettings
import io.github.asofwar.protocolalpha.autotunnel.TunnelRule
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import kotlinx.serialization.Serializable

/**
 * Non-secret facts about a stored tunnel: enough for lists and auto-tunneling
 * without decrypting the keys. Names are unique, because [TunnelState] reports
 * the running tunnel by name.
 */
@Serializable
data class TunnelEntry(
    /** Stable id; survives renames. */
    val id: String,
    /** Name shown in the UI, unique among tunnels. */
    val name: String,
    /** Server address for display: the UDP endpoint, else the HTTPS one. */
    val server: String,
    /** Wi-Fi names or addresses on which auto-tunneling picks this tunnel. */
    val wifiEntries: List<String> = emptyList(),
) {
    /** Helpers. */
    companion object {
        /** The display address of [profile]'s server. */
        fun serverOf(profile: TunnelProfile): String =
            profile.peer.endpoint ?: profile.peer.httpsEndpoint ?: ""
    }
}

/** Colour scheme choice. */
@Serializable
enum class ThemeMode {
    /** Follow the system. */
    SYSTEM,

    /** Always light. */
    LIGHT,

    /** Always dark. */
    DARK,
}

/**
 * Stored form of [AutoTunnelSettings]; kept separate so `:autotunnel` stays free
 * of serialization. Field meanings are documented there.
 */
@Serializable
data class AutoTunnelPrefs(
    val enabled: Boolean = false,
    val onWifi: Boolean = true,
    val onMobile: Boolean = false,
    val onEthernet: Boolean = false,
    val trustedWifi: List<String> = emptyList(),
    val exactWifi: List<String> = emptyList(),
    val useWildcards: Boolean = false,
    val stopOnNoNetwork: Boolean = false,
    val stopOnCaptivePortal: Boolean = true,
    val treatUnusableWifiAsMobile: Boolean = true,
    val wifiStopDelaySeconds: Int = (AutoTunnelSettings.DEFAULT_WIFI_STOP_DELAY_MILLIS / 1000).toInt(),
    val defaultTunnel: String? = null,
    val wifiTunnel: String? = null,
    val mobileTunnel: String? = null,
    val ethernetTunnel: String? = null,
) {
    /** The engine's view of these preferences. */
    fun toSettings(): AutoTunnelSettings = AutoTunnelSettings(
        enabled = enabled,
        onWifi = onWifi,
        onMobile = onMobile,
        onEthernet = onEthernet,
        trustedWifi = trustedWifi,
        exactWifi = exactWifi,
        useWildcards = useWildcards,
        stopOnNoNetwork = stopOnNoNetwork,
        stopOnCaptivePortal = stopOnCaptivePortal,
        treatUnusableWifiAsMobile = treatUnusableWifiAsMobile,
        wifiStopDelayMillis = wifiStopDelaySeconds * 1000L,
        defaultTunnel = defaultTunnel,
        wifiTunnel = wifiTunnel,
        mobileTunnel = mobileTunnel,
        ethernetTunnel = ethernetTunnel,
    )

    /** Drops references to a deleted tunnel. */
    fun forget(tunnelId: String): AutoTunnelPrefs = copy(
        defaultTunnel = defaultTunnel.takeUnless { it == tunnelId },
        wifiTunnel = wifiTunnel.takeUnless { it == tunnelId },
        mobileTunnel = mobileTunnel.takeUnless { it == tunnelId },
        ethernetTunnel = ethernetTunnel.takeUnless { it == tunnelId },
    )
}

/** Everything the apps remember besides the tunnels themselves. */
@Serializable
data class AppSettings(
    /** Colour scheme. */
    val theme: ThemeMode = ThemeMode.SYSTEM,
    /** Auto-tunneling rules. */
    val autoTunnel: AutoTunnelPrefs = AutoTunnelPrefs(),
    /** Bring the last tunnel back after a reboot (Android) or login (desktop). */
    val startOnBoot: Boolean = false,
    /** Id of the tunnel started last; used for starts by the system. */
    val lastTunnelId: String? = null,
)

/** The auto-tunneling view of the stored tunnels, in list order. */
fun List<TunnelEntry>.toRules(): List<TunnelRule> = map { TunnelRule(it.id, it.wifiEntries) }

/** Name of the tunnel [this] state is about, or null when none. */
val TunnelState.tunnelName: String?
    get() = when (this) {
        TunnelState.Down -> null
        is TunnelState.Connecting -> name
        is TunnelState.Up -> name
        is TunnelState.Error -> name
    }

/** True when the tunnel named in this state is starting or running. */
val TunnelState.isActive: Boolean
    get() = this is TunnelState.Connecting || this is TunnelState.Up

/** Screens of the app. The first three are tabs of the bottom bar. */
sealed interface Screen {
    /** Tunnel list. */
    data object Tunnels : Screen

    /** Auto-tunneling rules. */
    data object AutoTunnel : Screen

    /** App settings. */
    data object Settings : Screen

    /** One tunnel: status, counters and its settings. */
    data class TunnelDetail(val id: String) : Screen

    /** Editor for a new tunnel ([id] null) or an existing one. */
    data class TunnelEditor(val id: String?) : Screen

    /** Choice of apps that use or bypass the tunnel (Android). */
    data class SplitTunnel(val id: String) : Screen

    /** What the tunnels tried and why a connection failed. */
    data object Journal : Screen

    /** Searchable journal with redacted details and filtered export. */
    data object Diagnostics : Screen

    /** True for the screens reached from the bottom bar. */
    val isTab: Boolean get() = this == Tunnels || this == AutoTunnel || this == Settings
}
