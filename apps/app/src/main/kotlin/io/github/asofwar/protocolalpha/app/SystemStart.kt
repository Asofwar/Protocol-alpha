package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.tunnel.ProfileProvider
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import io.github.asofwar.protocolalpha.ui.SettingsStore
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import io.github.asofwar.protocolalpha.ui.TunnelStore

/**
 * The tunnel Android starts by itself (always-on VPN, also after a reboot):
 * the one the user started last ([io.github.asofwar.protocolalpha.ui.AppSettings.lastTunnelId]),
 * or the first of the list when that one is gone or none was started yet.
 * Null when there are no tunnels.
 */
internal fun systemStartTunnel(lastTunnelId: String?, tunnels: List<TunnelEntry>): String? =
    tunnels.firstOrNull { it.id == lastTunnelId }?.id ?: tunnels.firstOrNull()?.id

/**
 * Loads the profile for a start by the system, without any activity: the
 * stores read their files and the Keystore key on their own. The VPN service
 * wipes the returned profile.
 */
internal class LastTunnelProvider(
    private val store: TunnelStore,
    private val settings: SettingsStore,
) : ProfileProvider {
    override suspend fun profileForSystemStart(): TunnelProfile? {
        val id = systemStartTunnel(settings.settings.value.lastTunnelId, store.tunnels.value) ?: return null
        return store.load(id)
    }
}
