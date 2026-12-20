package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.app.WifiAccessPolicy.Step
import io.github.asofwar.protocolalpha.ui.WifiAccess
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class WifiAccessPolicyTest {
    @Test
    fun namesNeedWifiPreciseLocationAndLocationOn() {
        assertEquals(WifiAccess.GRANTED, WifiAccessPolicy.state(hasWifi = true, preciseLocation = true, locationOn = true))
        assertEquals(WifiAccess.NEEDS_PERMISSION, WifiAccessPolicy.state(hasWifi = true, preciseLocation = false, locationOn = true))
        assertEquals(WifiAccess.NEEDS_PERMISSION, WifiAccessPolicy.state(hasWifi = true, preciseLocation = true, locationOn = false))
        assertEquals(WifiAccess.UNSUPPORTED, WifiAccessPolicy.state(hasWifi = false, preciseLocation = true, locationOn = true))
    }

    @Test
    fun asksForThePermissionFirstThenForLocation() {
        assertEquals(Step.REQUEST_PERMISSION, WifiAccessPolicy.step(hasWifi = true, preciseLocation = false, locationOn = false))
        assertEquals(Step.OPEN_LOCATION_SETTINGS, WifiAccessPolicy.step(hasWifi = true, preciseLocation = true, locationOn = false))
        assertEquals(Step.NOTHING, WifiAccessPolicy.step(hasWifi = true, preciseLocation = true, locationOn = true))
        assertEquals(Step.NOTHING, WifiAccessPolicy.step(hasWifi = false, preciseLocation = false, locationOn = false))
    }

    @Test
    fun opensAppSettingsOnlyWhenAndroidShowedNoDialog() {
        // First refusal: Android now wants a rationale.
        assertFalse(WifiAccessPolicy.openAppSettingsAfterRefusal(rationaleBefore = false, rationaleAfter = true))
        // Second refusal: the dialog was shown, Android stops asking from now on.
        assertFalse(WifiAccessPolicy.openAppSettingsAfterRefusal(rationaleBefore = true, rationaleAfter = false))
        // Refused for good earlier: no dialog, only the settings can help.
        assertTrue(WifiAccessPolicy.openAppSettingsAfterRefusal(rationaleBefore = false, rationaleAfter = false))
    }
}
