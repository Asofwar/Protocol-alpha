package io.github.asofwar.protocolalpha.autotunnel

/** User settings of automatic tunnel switching, modelled on WG Tunnel. */
data class AutoTunnelSettings(
    /** Auto-tunneling is on. When off, the engine never starts or stops anything. */
    val enabled: Boolean = false,
    /** Keep a tunnel up on Wi-Fi networks that are not trusted. */
    val onWifi: Boolean = true,
    /** Keep a tunnel up on mobile data. */
    val onMobile: Boolean = false,
    /** Keep a tunnel up on Ethernet. */
    val onEthernet: Boolean = false,
    /** Trusted Wi-Fi entries (names or addresses): no tunnel on these networks. */
    val trustedWifi: List<String> = emptyList(),
    /** Names picked from the current Wi-Fi. Never parsed as patterns or addresses. */
    val exactWifi: List<String> = emptyList(),
    /** Entries may use `*`, `?`, `!` and `\` (see [WifiPattern]). */
    val useWildcards: Boolean = false,
    /** Stop the tunnel when the device has no network at all. */
    val stopOnNoNetwork: Boolean = false,
    /** Keep tunnels off on Wi-Fi with an unpassed sign-in page. */
    val stopOnCaptivePortal: Boolean = true,
    /** Apply mobile rules when the OS moved traffic off an unusable Wi-Fi. */
    val treatUnusableWifiAsMobile: Boolean = true,
    /** A trusted Wi-Fi must stay connected this long before the tunnel stops. */
    val wifiStopDelayMillis: Long = DEFAULT_WIFI_STOP_DELAY_MILLIS,
    /** Default tunnel; the first tunnel in the list when null or missing. */
    val defaultTunnel: String? = null,
    /** Preferred tunnel on untrusted Wi-Fi without a mapped tunnel. */
    val wifiTunnel: String? = null,
    /** Tunnel for mobile data. */
    val mobileTunnel: String? = null,
    /** Tunnel for Ethernet. */
    val ethernetTunnel: String? = null,
) {
    /** Defaults. */
    companion object {
        /** WG Tunnel's default delay, which keeps flapping Wi-Fi from toggling the tunnel. */
        const val DEFAULT_WIFI_STOP_DELAY_MILLIS: Long = 10_000
    }
}

/** A tunnel as auto-tunneling sees it: its id and the Wi-Fi entries mapped to it. */
data class TunnelRule(
    /** Tunnel id. */
    val id: String,
    /** Wi-Fi names or addresses on which this tunnel should be the one to start. */
    val wifiEntries: List<String> = emptyList(),
)

/** Why the engine wants no tunnel. */
enum class OffReason {
    /** No network is connected and [AutoTunnelSettings.stopOnNoNetwork] is on. */
    NO_NETWORK,

    /** The Wi-Fi network is trusted. */
    TRUSTED_WIFI,

    /** The Wi-Fi network shows a sign-in page. */
    CAPTIVE_PORTAL,

    /** Auto-tunneling is off for this network type. */
    NETWORK_TYPE_OFF,

    /** There is no tunnel to start. */
    NO_TUNNELS,
}

/** What auto-tunneling wants for the current network. */
sealed interface Target {
    /** A tunnel with this id should be up. */
    data class On(val tunnelId: String) : Target

    /** No tunnel should be up. */
    data class Off(val reason: OffReason) : Target

    /** Leave whatever is running alone. */
    data object Keep : Target
}

/**
 * Decides which tunnel, if any, should run on [network] (the result of
 * [activeNetwork]; null when there is no network). Pure function: no clock,
 * no state. Manual overrides and the stop delay live in [AutoTunnelController].
 *
 * Tunnel choice on untrusted Wi-Fi, most specific first:
 * 1. a tunnel mapped to the exact access point address;
 * 2. a tunnel mapped to the exact network name;
 * 3. a tunnel whose address wildcard matches;
 * 4. a tunnel whose name wildcard matches;
 * 5. [AutoTunnelSettings.wifiTunnel], then the default tunnel, then the first one.
 *
 * Among wildcards the longest pattern wins. Remaining ties go to the tunnel higher
 * in [tunnels]. A known address can establish trust without a name. An exception
 * that matches or cannot be checked blocks the entire list it belongs to.
 */
fun decide(network: Network?, settings: AutoTunnelSettings, tunnels: List<TunnelRule>): Target {
    if (!settings.enabled) return Target.Keep
    if (network == null) {
        return if (settings.stopOnNoNetwork) Target.Off(OffReason.NO_NETWORK) else Target.Keep
    }
    return when (network.kind) {
        NetworkKind.ETHERNET ->
            if (settings.onEthernet) startOrNone(settings.ethernetTunnel, settings, tunnels) else Target.Off(OffReason.NETWORK_TYPE_OFF)
        NetworkKind.MOBILE ->
            if (settings.onMobile) startOrNone(settings.mobileTunnel, settings, tunnels) else Target.Off(OffReason.NETWORK_TYPE_OFF)
        NetworkKind.WIFI -> decideWifi(network, settings, tunnels)
    }
}

private fun decideWifi(network: Network, settings: AutoTunnelSettings, tunnels: List<TunnelRule>): Target {
    if (network.captivePortal && settings.stopOnCaptivePortal) return Target.Off(OffReason.CAPTIVE_PORTAL)
    val trusted = WifiPatternList(settings.trustedWifi, settings.useWildcards)
    val exact = !network.ssid.isNullOrEmpty() && network.ssid in settings.exactWifi &&
        !trusted.blacklists(network.ssid, network.bssid)
    if (exact || trusted.contains(network.ssid, network.bssid)) return Target.Off(OffReason.TRUSTED_WIFI)
    if (!settings.onWifi) return Target.Off(OffReason.NETWORK_TYPE_OFF)
    val mapped = mappedTunnel(network, settings.useWildcards, tunnels)
    return if (mapped != null) Target.On(mapped) else startOrNone(settings.wifiTunnel, settings, tunnels)
}

private fun mappedTunnel(network: Network, wildcards: Boolean, tunnels: List<TunnelRule>): String? {
    val order = compareBy<WifiPatternList.Match> { it.rank }.thenByDescending { it.specificity }
    var best: Pair<String, WifiPatternList.Match>? = null
    for (tunnel in tunnels) {
        val match = WifiPatternList(tunnel.wifiEntries, wildcards).bestMatch(network.ssid, network.bssid) ?: continue
        // Strictly better only: on a tie the tunnel higher in the list keeps the spot.
        if (best == null || order.compare(match, best.second) < 0) best = tunnel.id to match
    }
    return best?.first
}

private fun startOrNone(preferred: String?, settings: AutoTunnelSettings, tunnels: List<TunnelRule>): Target {
    val id = resolveTunnel(preferred, settings, tunnels) ?: return Target.Off(OffReason.NO_TUNNELS)
    return Target.On(id)
}

/** The preferred tunnel if it still exists, else the default, else the first tunnel. */
fun resolveTunnel(preferred: String?, settings: AutoTunnelSettings, tunnels: List<TunnelRule>): String? {
    val ids = tunnels.map { it.id }
    return sequenceOf(preferred, settings.defaultTunnel).firstOrNull { it != null && it in ids } ?: ids.firstOrNull()
}

/**
 * Identity of a network for manual overrides: changing it ends the override.
 * The access point counts only when some rule names an address.
 */
data class NetworkIdentity(val kind: NetworkKind, val ssid: String?, val bssid: String?) {
    /** Construction from a network. */
    companion object {
        /** Identity of [network], or null when there is none. */
        fun of(network: Network?, withBssid: Boolean): NetworkIdentity? =
            network?.let { NetworkIdentity(it.kind, it.ssid, if (withBssid) it.bssid else null) }
    }
}
