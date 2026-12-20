package io.github.asofwar.protocolalpha.tunnel

import android.app.PendingIntent
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile

/**
 * Supplies a profile when Android starts the VPN by itself: always-on VPN,
 * including the start after boot. The app keeps the profiles (and the keys,
 * in the Android Keystore); the library only asks.
 */
public interface ProfileProvider {
    /**
     * The profile to start, or `null` to stay down (the state then becomes
     * [io.github.asofwar.protocolalpha.tunnel.api.TunnelState.Error] with no
     * name). The library owns the returned profile and wipes it when done.
     * Called off the main thread; an exception counts as `null`.
     */
    public suspend fun profileForSystemStart(): TunnelProfile?
}

/**
 * The app's part of the status notification of [AlphaVpnService]. The text
 * ("Connected: <name>") is built by the service in the device's language.
 */
public class NotificationConfig(
    /** Opened when the user taps the notification, usually the main activity; `null` for none. */
    public val contentIntent: PendingIntent? = null,
    /** Label of the disconnect action; `null` uses the library's own ("Disconnect"). */
    public val disconnectLabel: CharSequence? = null,
    /** Small icon resource of the notification; `0` uses the library's own. */
    public val smallIcon: Int = 0,
)

/**
 * Setup of the Android tunnel. Call [configure] from `Application.onCreate`:
 * the system may start the VPN service before any activity exists.
 */
public object AlphaTunnel {
    @Volatile
    internal var profileProvider: ProfileProvider? = null
        private set

    @Volatile
    internal var notification: NotificationConfig = NotificationConfig()
        private set

    /**
     * Registers the [provider] of profiles for system starts (`null`: such a
     * start ends in an error state) and the [notification] setup.
     */
    public fun configure(provider: ProfileProvider?, notification: NotificationConfig = NotificationConfig()) {
        profileProvider = provider
        this.notification = notification
    }
}
