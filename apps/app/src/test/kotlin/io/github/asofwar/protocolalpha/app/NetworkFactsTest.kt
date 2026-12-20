package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.autotunnel.Network
import io.github.asofwar.protocolalpha.autotunnel.NetworkKind
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class NetworkFactsTest {
    @Test
    fun mapsWifiWithCleanedNameAndAddress() {
        val facts = LinkFacts(wifi = true, ssid = "\"Home\"", bssid = "AA:BB:CC:DD:EE:FF", validated = true)
        assertEquals(
            Network(NetworkKind.WIFI, ssid = "Home", bssid = "aa:bb:cc:dd:ee:ff", validated = true),
            NetworkFacts.toNetwork(facts),
        )
    }

    @Test
    fun hiddenWifiNameAndAddressBecomeUnknown() {
        val facts = LinkFacts(wifi = true, ssid = "<unknown ssid>", bssid = "02:00:00:00:00:00", validated = true)
        val network = NetworkFacts.toNetwork(facts)
        assertEquals(NetworkKind.WIFI, network?.kind)
        assertNull(network?.ssid)
        assertNull(network?.bssid)
    }

    @Test
    fun mapsMobileAndEthernetWithoutWifiFields() {
        assertEquals(
            Network(NetworkKind.MOBILE, validated = false),
            NetworkFacts.toNetwork(LinkFacts(cellular = true, ssid = "\"stray\"")),
        )
        assertEquals(
            Network(NetworkKind.ETHERNET, validated = true),
            NetworkFacts.toNetwork(LinkFacts(ethernet = true, validated = true)),
        )
    }

    @Test
    fun keepsValidationAndSignInPage() {
        val network = NetworkFacts.toNetwork(LinkFacts(wifi = true, ssid = "\"Cafe\"", validated = false, captivePortal = true))
        assertEquals(false, network?.validated)
        assertEquals(true, network?.captivePortal)
    }

    @Test
    fun ignoresVpnsAndOtherTransports() {
        // The tunnel itself, also when it reports the transports under it.
        assertNull(NetworkFacts.toNetwork(LinkFacts(vpn = true)))
        assertNull(NetworkFacts.toNetwork(LinkFacts(vpn = true, wifi = true, ssid = "\"Home\"")))
        // Bluetooth or USB tethering: no transport auto-tunneling has rules for.
        assertNull(NetworkFacts.toNetwork(LinkFacts()))
    }

    @Test
    fun ethernetWinsWhenANetworkReportsSeveralTransports() {
        assertEquals(NetworkKind.ETHERNET, NetworkFacts.toNetwork(LinkFacts(ethernet = true, wifi = true))?.kind)
        assertEquals(NetworkKind.WIFI, NetworkFacts.toNetwork(LinkFacts(wifi = true, cellular = true))?.kind)
    }

    @Test
    fun listOrderDoesNotDependOnReportOrder() {
        val wifi = LinkFacts(wifi = true, ssid = "\"Home\"", validated = true)
        val mobile = LinkFacts(cellular = true, validated = true)
        val ethernet = LinkFacts(ethernet = true, validated = true)
        val vpn = LinkFacts(vpn = true)
        val one = NetworkFacts.networks(listOf(mobile, vpn, wifi, ethernet))
        val other = NetworkFacts.networks(listOf(ethernet, wifi, vpn, mobile))
        assertEquals(one, other)
        assertEquals(listOf(NetworkKind.ETHERNET, NetworkKind.WIFI, NetworkKind.MOBILE), one.map { it.kind })
        assertEquals(emptyList(), NetworkFacts.networks(emptyList()))
    }
}
