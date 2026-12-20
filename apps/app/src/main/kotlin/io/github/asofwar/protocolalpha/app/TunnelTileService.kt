package io.github.asofwar.protocolalpha.app

import android.annotation.SuppressLint
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import io.github.asofwar.protocolalpha.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/**
 * Quick-settings tile: shows the tunnel that runs, or the one started last,
 * and toggles it ([TilePolicy]). A tap counts as a manual toggle, so it
 * holds off auto-tunneling until the next network, as the app's switch does.
 *
 * On a locked device the tap asks for the unlock first: turning the VPN off
 * from the lock screen would let anyone holding the phone do it.
 */
class TunnelTileService : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var listening: Job? = null

    private val app: AlphaApplication
        get() = application as AlphaApplication

    override fun onStartListening() {
        super.onStartListening()
        listening?.cancel()
        val controller = app.controller
        listening = scope.launch {
            combine(controller.tunnelState, controller.tunnels, controller.settings) { state, tunnels, settings ->
                TilePolicy.view(state, tunnels, settings.lastTunnelId)
            }.collect(::show)
        }
    }

    override fun onStopListening() {
        listening?.cancel()
        listening = null
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) unlockAndRun { toggle() } else toggle()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun toggle() {
        val controller = app.controller
        val click = TilePolicy.click(
            state = controller.tunnelState.value,
            tunnels = controller.tunnels.value,
            lastTunnelId = controller.settings.value.lastTunnelId,
            vpnAllowed = VpnService.prepare(this) == null,
        )
        when (click) {
            TilePolicy.Click.Stop -> app.stopTunnelByHand()
            is TilePolicy.Click.Start -> controller.setTunnelEnabled(click.tunnelId, true)
            TilePolicy.Click.OpenApp -> openApp()
        }
    }

    private fun show(view: TilePolicy.View) {
        val tile: Tile = qsTile ?: return
        tile.state = when (view.mode) {
            TilePolicy.Mode.ACTIVE -> Tile.STATE_ACTIVE
            TilePolicy.Mode.INACTIVE -> Tile.STATE_INACTIVE
            TilePolicy.Mode.UNAVAILABLE -> Tile.STATE_UNAVAILABLE
        }
        tile.label = view.tunnelName ?: getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (view.status) {
                TilePolicy.Status.UP -> getString(R.string.tile_up)
                TilePolicy.Status.CONNECTING -> getString(R.string.tile_connecting)
                TilePolicy.Status.DOWN -> getString(R.string.tile_down)
                TilePolicy.Status.ERROR -> getString(R.string.tile_error)
                null -> getString(R.string.tile_no_tunnels)
            }
        }
        tile.updateTile()
    }

    // The Intent variant is the only one before Android 14 and throws from 14 on.
    // Lint flags any call of it, even one behind the version check below.
    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openApp() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(app.openAppIntent())
        } else {
            val intent = Intent(this, MainActivity::class.java)
                .setAction(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
