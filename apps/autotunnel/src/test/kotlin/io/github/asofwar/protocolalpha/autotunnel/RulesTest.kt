package io.github.asofwar.protocolalpha.autotunnel

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class RulesTest {
    private val on = AutoTunnelSettings(enabled = true, onWifi = true, onMobile = true, onEthernet = true)
    private val tunnels = listOf(TunnelRule("first"), TunnelRule("second"), TunnelRule("third"))

    private fun wifi(ssid: String?, bssid: String? = null, validated: Boolean = true, portal: Boolean = false) =
        Network(NetworkKind.WIFI, ssid, bssid, validated, portal)

    private val mobile = Network(NetworkKind.MOBILE)
    private val ethernet = Network(NetworkKind.ETHERNET)

    @Test
    fun observedNamesAreAlwaysLiteralAndDoNotOverrideExceptions() {
        val names = listOf("Home-*", "?", "!Home", " Work ", "a\\b", "aa:bb:cc:dd:ee:ff")
        val trusted = Target.Off(OffReason.TRUSTED_WIFI)
        for (wildcards in listOf(false, true)) {
            val settings = on.copy(exactWifi = names, useWildcards = wildcards)
            for (name in names) assertEquals(trusted, decide(wifi(name), settings, tunnels))
            for (name in listOf("Home-A", "A", "Home", "Work", "ab", null, "")) {
                assertEquals(Target.On("first"), decide(wifi(name, names.last()), settings, tunnels))
            }
        }
        val blocked = on.copy(useWildcards = true, exactWifi = names, trustedWifi = listOf("!Home*", "!aa:bb:cc:*"))
        assertEquals(Target.On("first"), decide(wifi("Home-*"), blocked, tunnels))
        assertEquals(Target.On("first"), decide(wifi("?", names.last()), blocked, tunnels))
    }

    @Test
    fun missingIdentifiersCannotClearTrustExceptions() {
        val clear = "11:22:33:44:55:66"
        val ap = "aa:bb:cc:dd:ee:ff"
        val wildcard = on.copy(useWildcards = true, trustedWifi = listOf("*", "!aa:bb:cc:*"))
        val picked = wildcard.copy(trustedWifi = listOf("!aa:bb:cc:*"), exactWifi = listOf("Cafe"))
        val address = wildcard.copy(trustedWifi = listOf(ap, "!Guest*"))
        val trusted = Target.Off(OffReason.TRUSTED_WIFI)
        for (missing in listOf(null, "")) {
            assertEquals(Target.On("first"), decide(wifi("Cafe", missing), wildcard, tunnels))
            assertEquals(Target.On("first"), decide(wifi(missing, clear), wildcard, tunnels))
            assertEquals(Target.On("first"), decide(wifi("Cafe", missing), picked, tunnels))
            assertEquals(Target.On("first"), decide(wifi(missing, ap), address, tunnels))
            assertEquals(trusted, decide(wifi(missing, ap), address.copy(useWildcards = false), tunnels))
        }
        assertEquals(trusted, decide(wifi("Cafe", clear), picked, tunnels))
    }

    @Test
    fun missingIdentifiersSkipOnlyTheMappingWithAnUncheckedException() {
        val ap = "aa:bb:cc:dd:ee:ff"
        val s = on.copy(useWildcards = true)
        val mapped = listOf(
            TunnelRule("fallback"),
            TunnelRule("cafe", listOf("Cafe", "!aa:bb:cc:*")),
            TunnelRule("ap", listOf(ap, "!Guest*")),
        )
        for (missing in listOf(null, "")) {
            assertEquals(Target.On("fallback"), decide(wifi("Cafe", missing), s, mapped))
            assertEquals(Target.On("fallback"), decide(wifi(missing, ap), s, mapped))
        }
        assertEquals(Target.On("ap"), decide(wifi("Cafe", ap), s, mapped))
        val another = TunnelRule("other", listOf("Ca*"))
        assertEquals(Target.On("other"), decide(wifi("Cafe"), s, mapped + another))
    }

    @Test
    fun networkPriority() {
        assertEquals(ethernet, activeNetwork(listOf(mobile, wifi("Home"), ethernet), true))
        assertEquals(wifi("Home"), activeNetwork(listOf(mobile, wifi("Home")), true))
        assertEquals(mobile, activeNetwork(listOf(mobile), true))
        assertNull(activeNetwork(emptyList(), true))
    }

    @Test
    fun unusableWifiCountsAsMobile() {
        val bad = wifi("Home", validated = false)
        assertEquals(mobile, activeNetwork(listOf(bad, mobile), treatUnusableWifiAsMobile = true))
        assertEquals(bad, activeNetwork(listOf(bad, mobile), treatUnusableWifiAsMobile = false))
        // Without mobile data the unvalidated Wi-Fi is all there is.
        assertEquals(bad, activeNetwork(listOf(bad), treatUnusableWifiAsMobile = true))
    }

    @Test
    fun disabledKeepsEverything() {
        assertEquals(Target.Keep, decide(mobile, on.copy(enabled = false), tunnels))
    }

    @Test
    fun noNetwork() {
        assertEquals(Target.Keep, decide(null, on, tunnels))
        assertEquals(Target.Off(OffReason.NO_NETWORK), decide(null, on.copy(stopOnNoNetwork = true), tunnels))
    }

    @Test
    fun perTypeToggles() {
        assertEquals(Target.Off(OffReason.NETWORK_TYPE_OFF), decide(mobile, on.copy(onMobile = false), tunnels))
        assertEquals(Target.Off(OffReason.NETWORK_TYPE_OFF), decide(ethernet, on.copy(onEthernet = false), tunnels))
        assertEquals(Target.Off(OffReason.NETWORK_TYPE_OFF), decide(wifi("Cafe"), on.copy(onWifi = false), tunnels))
    }

    @Test
    fun perTypeTunnelsFallBackToDefaultThenFirst() {
        assertEquals(Target.On("first"), decide(mobile, on, tunnels))
        assertEquals(Target.On("second"), decide(mobile, on.copy(defaultTunnel = "second"), tunnels))
        assertEquals(Target.On("third"), decide(mobile, on.copy(defaultTunnel = "second", mobileTunnel = "third"), tunnels))
        assertEquals(Target.On("third"), decide(ethernet, on.copy(ethernetTunnel = "third"), tunnels))
        // A deleted preferred tunnel falls back.
        assertEquals(Target.On("second"), decide(mobile, on.copy(defaultTunnel = "second", mobileTunnel = "gone"), tunnels))
        assertEquals(Target.Off(OffReason.NO_TUNNELS), decide(mobile, on, emptyList()))
    }

    @Test
    fun trustedWifiStopsTunnel() {
        val s = on.copy(trustedWifi = listOf("Home"))
        assertEquals(Target.Off(OffReason.TRUSTED_WIFI), decide(wifi("Home"), s, tunnels))
        assertEquals(Target.On("first"), decide(wifi("Cafe"), s, tunnels))
        // Unknown name: stay protected.
        assertEquals(Target.On("first"), decide(wifi(null), s, tunnels))
        // Trusted Wi-Fi wins even when Wi-Fi tunneling is off.
        assertEquals(Target.Off(OffReason.TRUSTED_WIFI), decide(wifi("Home"), s.copy(onWifi = false), tunnels))
    }

    @Test
    fun captivePortal() {
        assertEquals(Target.Off(OffReason.CAPTIVE_PORTAL), decide(wifi("Hotel", portal = true), on, tunnels))
        assertEquals(Target.On("first"), decide(wifi("Hotel", portal = true), on.copy(stopOnCaptivePortal = false), tunnels))
    }

    @Test
    fun wifiMappingSpecificityOrder() {
        val s = on.copy(useWildcards = true, wifiTunnel = "third")
        val mapped = listOf(
            TunnelRule("byNameWildcard", listOf("Office*")),
            TunnelRule("byLongerNameWildcard", listOf("Office-5G*")),
            TunnelRule("byBssidWildcard", listOf("aa:bb:cc:*")),
            TunnelRule("byName", listOf("Office-5G")),
            TunnelRule("byBssid", listOf("aa:bb:cc:dd:ee:ff")),
            TunnelRule("third"),
        )
        assertEquals(Target.On("byBssid"), decide(wifi("Office-5G", "aa:bb:cc:dd:ee:ff"), s, mapped))
        assertEquals(Target.On("byName"), decide(wifi("Office-5G", "aa:bb:cc:00:00:00"), s, mapped))
        assertEquals(Target.On("byBssidWildcard"), decide(wifi("Office-5G-2", "aa:bb:cc:00:00:00"), s, mapped))
        assertEquals(Target.On("byLongerNameWildcard"), decide(wifi("Office-5G-2", "11:22:33:44:55:66"), s, mapped))
        assertEquals(Target.On("byNameWildcard"), decide(wifi("Office-2G"), s, mapped))
        assertEquals(Target.On("third"), decide(wifi("Cafe"), s, mapped))
    }

    @Test
    fun tiesGoToTheTunnelHigherInTheList() {
        val s = on.copy(useWildcards = true)
        val mapped = listOf(TunnelRule("a", listOf("Net*")), TunnelRule("b", listOf("Net*")))
        assertEquals(Target.On("a"), decide(wifi("Net1"), s, mapped))
        assertEquals(Target.On("b"), decide(wifi("Net1"), s, mapped.reversed()))
    }

    @Test
    fun blacklistedTunnelIsSkipped() {
        val s = on.copy(useWildcards = true, defaultTunnel = "fallback")
        val mapped = listOf(
            TunnelRule("work", listOf("Corp*", "!Corp-Guest")),
            TunnelRule("fallback"),
        )
        assertEquals(Target.On("work"), decide(wifi("Corp-Main"), s, mapped))
        assertEquals(Target.On("fallback"), decide(wifi("Corp-Guest"), s, mapped))
    }

    @Test
    fun ssidNormalization() {
        assertEquals("Home", Network.normalizeSsid("\"Home\""))
        assertEquals("Home", Network.normalizeSsid("Home"))
        assertNull(Network.normalizeSsid("<unknown ssid>"))
        assertNull(Network.normalizeSsid("\"\""))
        assertNull(Network.normalizeSsid(null))
        assertEquals("aa:bb:cc:dd:ee:ff", Network.normalizeBssid("AA:BB:CC:DD:EE:FF"))
        assertNull(Network.normalizeBssid("02:00:00:00:00:00"))
    }
}
