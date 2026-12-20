package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.ui.Screen
import io.github.asofwar.protocolalpha.ui.ThemeMode

/**
 * True when the system back gesture belongs to the app: the same cases in
 * which [io.github.asofwar.protocolalpha.ui.AppController.back] moves. On the
 * tunnel list it belongs to the system, which then closes the activity (with
 * the predictive back animation).
 */
internal fun canGoBack(stack: List<Screen>): Boolean =
    stack.size > 1 || stack.lastOrNull().let { it != null && it != Screen.Tunnels }

/** True when the system bars need light icons: the app shows its dark theme. */
internal fun darkSystemBars(theme: ThemeMode, systemDark: Boolean): Boolean = when (theme) {
    ThemeMode.SYSTEM -> systemDark
    ThemeMode.LIGHT -> false
    ThemeMode.DARK -> true
}

/**
 * True while the screen on top works with a tunnel's keys (the editor), which
 * the window then hides from screenshots and the recent-apps preview
 * (`FLAG_SECURE`, ROADMAP T-20).
 */
internal fun showsKeys(stack: List<Screen>): Boolean = stack.lastOrNull() is Screen.TunnelEditor
