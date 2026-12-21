package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.ui.TunnelEntry

/** One explicit action, never "toggle whatever is running now". */
internal data class WidgetButton(val id: String, val enable: Boolean)

/** A missing button opens the app for consent or profile selection. */
internal data class WidgetModel(val view: TilePolicy.View, val button: WidgetButton?) {
    /** Return only the current, explicitly requested action for an installed widget. */
    fun command(widgetId: Int, installed: IntArray, target: String?, enable: Boolean?, locked: Boolean): WidgetButton? {
        if (widgetId <= 0 || widgetId !in installed || enable == null) return null
        return button?.takeIf { accepts(target, enable, locked) }
    }

    fun accepts(id: String?, enable: Boolean, locked: Boolean): Boolean =
        !locked && button != null && button.id == id && button.enable == enable
}

/** A launcher may deliver a cached click after the active tunnel has changed. */
internal fun widgetModel(
    state: TunnelState,
    tunnels: List<TunnelEntry>,
    lastId: String?,
    allowed: Boolean,
): WidgetModel {
    val action = when (val click = TilePolicy.click(state, tunnels, lastId, allowed)) {
        is TilePolicy.Click.Start -> WidgetButton(click.tunnelId, true)
        TilePolicy.Click.Stop -> runningTunnelId(state, tunnels)?.let { WidgetButton(it, false) }
        TilePolicy.Click.OpenApp -> null
    }
    return WidgetModel(TilePolicy.view(state, tunnels, lastId), action)
}
