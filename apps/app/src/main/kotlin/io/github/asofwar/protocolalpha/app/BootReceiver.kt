package io.github.asofwar.protocolalpha.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import kotlinx.coroutines.launch

/**
 * Brings auto-tunneling or the last tunnel back after a reboot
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
        val decision = BootPolicy.decide(
            trigger = trigger,
            settings = app.controller.settings.value,
            tunnels = app.controller.tunnels.value,
            vpnAllowed = VpnService.prepare(context) == null,
        )
        when (decision) {
            BootPolicy.Decision.Nothing -> {}
            BootPolicy.Decision.AutoTunnel -> AutoTunnelService.sync(context, enabled = true)
            is BootPolicy.Decision.StartTunnel -> {
                // Loading the profile suspends; keep the broadcast open meanwhile
                // (Android allows about 10 s, the Keystore needs milliseconds).
                val pending = goAsync()
                app.scope.launch {
                    try {
                        app.startStoredTunnel(decision.tunnelId)
                    } finally {
                        pending.finish()
                    }
                }
            }
        }
    }
}
