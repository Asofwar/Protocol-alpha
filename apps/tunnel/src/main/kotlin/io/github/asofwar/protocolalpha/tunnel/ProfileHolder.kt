package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile

/**
 * Hands a profile from [AndroidTunnelBackend.start] to [AlphaVpnService]
 * inside the process.
 *
 * Intent extras are not an option: they are parceled through system_server,
 * and the keys must not leave the process. The holder owns the profile it
 * holds and wipes it when it is replaced or cleared; [take] passes that
 * ownership on.
 */
internal class ProfileHolder {
    private var pending: TunnelProfile? = null

    /** Holds [profile], wiping the one it replaces. */
    @Synchronized
    fun put(profile: TunnelProfile) {
        if (pending !== profile) pending?.wipe()
        pending = profile
    }

    /** Takes the held profile; the caller wipes it after use. */
    @Synchronized
    fun take(): TunnelProfile? {
        val profile = pending
        pending = null
        return profile
    }

    /** Wipes and drops the held profile. */
    @Synchronized
    fun clear() {
        pending?.wipe()
        pending = null
    }
}
