package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.ui.Screen
import io.github.asofwar.protocolalpha.ui.ThemeMode
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ScreenRulesTest {
    @Test
    fun backBelongsToTheAppExceptOnTheTunnelList() {
        assertFalse(canGoBack(listOf(Screen.Tunnels)))
        assertFalse(canGoBack(emptyList()))
        assertTrue(canGoBack(listOf(Screen.Settings)))
        assertTrue(canGoBack(listOf(Screen.AutoTunnel)))
        assertTrue(canGoBack(listOf(Screen.Tunnels, Screen.TunnelDetail("a1"))))
        assertTrue(canGoBack(listOf(Screen.Tunnels, Screen.TunnelDetail("a1"), Screen.TunnelEditor("a1"))))
    }

    @Test
    fun onlyTheEditorIsHiddenFromScreenshots() {
        assertTrue(showsKeys(listOf(Screen.Tunnels, Screen.TunnelEditor(null))))
        assertTrue(showsKeys(listOf(Screen.Tunnels, Screen.TunnelDetail("a1"), Screen.TunnelEditor("a1"))))
        assertFalse(showsKeys(listOf(Screen.Tunnels, Screen.TunnelDetail("a1"))))
        assertFalse(showsKeys(listOf(Screen.Tunnels)))
        assertFalse(showsKeys(emptyList()))
    }

    @Test
    fun barIconsFollowTheAppTheme() {
        assertTrue(darkSystemBars(ThemeMode.SYSTEM, systemDark = true))
        assertFalse(darkSystemBars(ThemeMode.SYSTEM, systemDark = false))
        assertTrue(darkSystemBars(ThemeMode.DARK, systemDark = false))
        assertFalse(darkSystemBars(ThemeMode.LIGHT, systemDark = true))
    }
}
