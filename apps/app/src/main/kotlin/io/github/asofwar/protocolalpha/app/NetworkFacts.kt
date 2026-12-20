package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.autotunnel.Network
import io.github.asofwar.protocolalpha.autotunnel.NetworkKind

/**
 * What Android reports about one network, as plain values: [NetworkMonitor]
 * fills it from `NetworkCapabilities` and `WifiInfo`, and [NetworkFacts]
 * turns it into the `:autotunnel` view, on the JVM in tests.
 */
internal data class LinkFacts(
    /** `TRANSPORT_WIFI`. */
    val wifi: Boolean = false,
    /** `TRANSPORT_CELLULAR`. */
    val cellular: Boolean = false,
    /** `TRANSPORT_ETHERNET`. */
    val ethernet: Boolean = false,
    /** `TRANSPORT_VPN`: this app's tunnel or another VPN. */
    val vpn: Boolean = false,
    /** Wi-Fi name as Android reports it: quoted, or `<unknown ssid>` when hidden. */
    val ssid: String? = null,
    /** Access point address; `02:00:00:00:00:00` when hidden. */
    val bssid: String? = null,
    /** `NET_CAPABILITY_VALIDATED`: Android reached the internet through it. */
    val validated: Boolean = false,
    /** `NET_CAPABILITY_CAPTIVE_PORTAL`: a sign-in page is not passed yet. */
    val captivePortal: Boolean = false,
)

/** Maps Android's networks to the `:autotunnel` [Network]. */
internal object NetworkFacts {
    /**
     * The auto-tunneling view of one network, or null for networks it has no
     * rules for: VPNs (the tunnel itself must not count as a network) and
     * other transports such as Bluetooth or USB tethering.
     */
    fun toNetwork(facts: LinkFacts): Network? {
        if (facts.vpn) return null
        val kind = when {
            facts.ethernet -> NetworkKind.ETHERNET
            facts.wifi -> NetworkKind.WIFI
            facts.cellular -> NetworkKind.MOBILE
            else -> return null
        }
        val wifi = kind == NetworkKind.WIFI
        return Network(
            kind = kind,
            ssid = if (wifi) Network.normalizeSsid(facts.ssid) else null,
            bssid = if (wifi) Network.normalizeBssid(facts.bssid) else null,
            validated = facts.validated,
            captivePortal = facts.captivePortal,
        )
    }

    /**
     * All networks of [links] in a stable order (type, then name and
     * address), so the same set of networks always gives an equal list,
     * whatever order Android reported them in.
     */
    fun networks(links: Collection<LinkFacts>): List<Network> =
        links.mapNotNull(::toNetwork).sortedWith(ORDER)

    private val ORDER: Comparator<Network> = compareBy<Network>(
        { it.kind.ordinal },
        { it.ssid ?: "" },
        { it.bssid ?: "" },
        { !it.validated },
        { it.captivePortal },
    )
}
