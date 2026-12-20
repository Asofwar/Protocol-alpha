package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.app.WifiAccessPolicy.Step
import io.github.asofwar.protocolalpha.ui.WifiAccess
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class WifiAccessPolicyTest {
    @Test
    fun namesNeedWifiBothLocationPermissionsAndLocationOn() {
        assertEquals(WifiAccess.GRANTED, state(precise = true, background = true, on = true))
        assertEquals(WifiAccess.NEEDS_PERMISSION, state(precise = false, background = true, on = true))
        assertEquals(WifiAccess.NEEDS_PERMISSION, state(precise = true, background = false, on = true))
        assertEquals(WifiAccess.NEEDS_PERMISSION, state(precise = true, background = true, on = false))
        assertEquals(
            WifiAccess.UNSUPPORTED,
            WifiAccessPolicy.state(hasWifi = false, preciseLocation = true, backgroundLocation = true, locationOn = true),
        )
    }

    @Test
    fun asksForPreciseThenBackgroundLocationThenForLocationOn() {
        assertEquals(Step.REQUEST_PERMISSION, step(precise = false, background = false, on = false))
        // Android 11+ ignores a background request made together with the foreground one.
        assertEquals(Step.REQUEST_PERMISSION, step(precise = false, background = true, on = true))
        assertEquals(Step.REQUEST_BACKGROUND_PERMISSION, step(precise = true, background = false, on = false))
        assertEquals(Step.OPEN_LOCATION_SETTINGS, step(precise = true, background = true, on = false))
        assertEquals(Step.NOTHING, step(precise = true, background = true, on = true))
        assertEquals(
            Step.NOTHING,
            WifiAccessPolicy.step(hasWifi = false, preciseLocation = false, backgroundLocation = false, locationOn = false),
        )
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

    private fun state(precise: Boolean, background: Boolean, on: Boolean) =
        WifiAccessPolicy.state(hasWifi = true, preciseLocation = precise, backgroundLocation = background, locationOn = on)

    private fun step(precise: Boolean, background: Boolean, on: Boolean) =
        WifiAccessPolicy.step(hasWifi = true, preciseLocation = precise, backgroundLocation = background, locationOn = on)
}
