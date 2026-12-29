package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.ui.PlatformTraits
import io.github.asofwar.protocolalpha.ui.Strings
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals

class WifiHintsTest {
    @Test
    fun windowsAsksForNameAndWarnsAboutBssidExceptionsInBothEditors() {
        val traits = DesktopPlatformServices.traitsFor("Windows 11")
        assertEquals("Имя сети Wi-Fi", Strings.autoEntry(traits))
        val trusted = Strings.trustedWifiHint(traits)
        val profile = Strings.wifiForTunnelHint(traits)
        for (hint in listOf(trusted, profile)) {
            assertContains(hint, "пропустит весь список")
            assertContains(hint, "исключение по адресу точки (BSSID)")
        }
        assertContains(trusted, "туннель выключается")
        assertContains(profile, "Шаблоны * ? !")
    }

    @Test
    fun linuxAndAndroidStillOfferAccessPointAddresses() {
        val android = PlatformTraits(
            isAndroid = true,
            hasMobileData = true,
            canScanQr = true,
            supportsSplitTunneling = true,
            reportsCaptivePortal = true,
            supportsStartOnBoot = true,
            hasSystemVpnSettings = true,
        )
        for (traits in listOf(DesktopPlatformServices.traitsFor("Linux"), android)) {
            assertEquals("Имя сети или адрес точки доступа", Strings.autoEntry(traits))
            assertEquals("На этих сетях туннель выключается.", Strings.trustedWifiHint(traits))
            assertEquals(
                "Имя сети или адрес точки доступа. Шаблоны * ? ! работают, если они включены в автовключении.",
                Strings.wifiForTunnelHint(traits),
            )
        }
    }
}
