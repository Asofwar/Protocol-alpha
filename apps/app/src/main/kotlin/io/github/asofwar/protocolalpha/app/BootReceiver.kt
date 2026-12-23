package io.github.asofwar.protocolalpha.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import io.github.asofwar.protocolalpha.ui.isActive
import kotlinx.coroutines.launch

/**
 * Brings auto-tunneling or a tunnel back after a reboot
 * (`BOOT_COMPLETED`) or an update of the app (`MY_PACKAGE_REPLACED`), as
 * [BootPolicy] decides.
 *
 * Not exported: both broadcasts come from the system, which reaches
 * receivers that are not exported. `LOCKED_BOOT_COMPLETED` is not used: the
 * profiles live in credential-encrypted storage, readable only after the
 * first unlock. Both broadcasts exempt the app from the limits on starting
 * foreground services from the background, and so does the VPN consent.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val trigger = when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED -> BootPolicy.Trigger.BOOT
            Intent.ACTION_MY_PACKAGE_REPLACED -> BootPolicy.Trigger.UPDATE
            else -> return
        }
        val app = context.applicationContext as AlphaApplication
        if (trigger == BootPolicy.Trigger.UPDATE) UpdateNotice.cancel(context)
        val decision = BootPolicy.decide(
            trigger = trigger,
            settings = app.controller.settings.value,
            tunnels = app.controller.tunnels.value,
            vpnAllowed = VpnService.prepare(context) == null,
            interrupted = app.interrupted.before,
        )
        when (decision) {
            BootPolicy.Decision.Nothing -> {}
            is BootPolicy.Decision.AutoTunnel -> {
                val runs = AutoTunnelService.sync(context, enabled = true)
                val id = decision.resume ?: return
                start(app, id) {
                    // The service has to hear of it, or its rules stop the tunnel.
                    if (runs) app.platform.awaitAutoTunnel(SERVICE_START_MS)
                }
            }
            is BootPolicy.Decision.StartTunnel -> start(app, decision.tunnelId) {}
        }
    }

    /**
     * Starts tunnel [id] after [ready] as the user would. Loading the profile
     * suspends; the broadcast stays open meanwhile (Android allows about 10 s,
     * the Keystore needs milliseconds).
     */
    private fun start(app: AlphaApplication, id: String, ready: suspend () -> Unit) {
        val pending = goAsync()
        app.scope.launch {
            try {
                ready()
                // Always-on VPN or the rules may have been faster.
                if (app.controller.tunnelState.value.isActive) return@launch
                if (app.startStoredTunnel(id)) app.platform.onManualToggle(id)
            } finally {
                pending.finish()
            }
        }
    }

    private companion object {
        /** The service starts in the same process, right after [onReceive]. */
        const val SERVICE_START_MS = 5_000L
    }
}
