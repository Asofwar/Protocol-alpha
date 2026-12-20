package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.ui.TunnelEntry

/**
 * What the quick-settings tile shows and does. The tile toggles one tunnel:
 * the one that runs, or else the one started last (the first in the list
 * when that one is gone), the same choice as for always-on VPN.
 */
internal object TilePolicy {
    /** State of the tile. */
    enum class Mode {
        /** A tunnel is starting or up. */
        ACTIVE,

        /** No tunnel runs; a tap starts [View.tunnelName]. */
        INACTIVE,

        /** No tunnels at all; a tap opens the app. */
        UNAVAILABLE,
    }

    /** Status line under the name (Android 10+). */
    enum class Status {
        UP,
        CONNECTING,
        DOWN,
        ERROR,
    }

    /** What the tile shows. */
    data class View(val mode: Mode, val tunnelName: String?, val status: Status?)

    /** What a tap does. */
    sealed interface Click {
        /** Stop the running tunnel by hand. */
        data object Stop : Click

        /** Start [tunnelId] by hand. */
        data class Start(val tunnelId: String) : Click

        /** Open the app: there is nothing to toggle, or the VPN needs the user's consent first. */
        data object OpenApp : Click
    }

    /** The tile for [state], the stored [tunnels] and the last started tunnel. */
    fun view(state: TunnelState, tunnels: List<TunnelEntry>, lastTunnelId: String?): View {
        when (state) {
            is TunnelState.Up -> return View(Mode.ACTIVE, state.name, Status.UP)
            is TunnelState.Connecting -> return View(Mode.ACTIVE, state.name, Status.CONNECTING)
            TunnelState.Down, is TunnelState.Error -> {}
        }
        val target = systemStartTunnel(lastTunnelId, tunnels)
        val name = tunnels.firstOrNull { it.id == target }?.name ?: return View(Mode.UNAVAILABLE, null, null)
        val status = if (state is TunnelState.Error && state.name == name) Status.ERROR else Status.DOWN
        return View(Mode.INACTIVE, name, status)
    }

    /** What a tap does; [vpnAllowed] is whether the user has accepted this app's VPN. */
    fun click(state: TunnelState, tunnels: List<TunnelEntry>, lastTunnelId: String?, vpnAllowed: Boolean): Click {
        if (state is TunnelState.Up || state is TunnelState.Connecting) return Click.Stop
        val target = systemStartTunnel(lastTunnelId, tunnels) ?: return Click.OpenApp
        // The consent dialog needs an activity; the app asks for it on its switch.
        return if (vpnAllowed) Click.Start(target) else Click.OpenApp
    }
}
