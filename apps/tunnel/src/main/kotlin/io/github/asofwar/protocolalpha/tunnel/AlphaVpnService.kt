package io.github.asofwar.protocolalpha.tunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Starts the profile held by [TunnelRuntime.profiles]; sent by [AndroidTunnelBackend]. */
internal const val ACTION_START: String = "io.github.asofwar.protocolalpha.tunnel.action.START"

/** Stops the tunnel; sent by the notification's disconnect action. */
internal const val ACTION_STOP: String = "io.github.asofwar.protocolalpha.tunnel.action.STOP"

private const val CHANNEL_ID = "alpha_tunnel"
private const val NOTIFICATION_ID = 1

/** How long one `nextEvent` call waits, so a cancelled event loop ends soon. */
private const val EVENT_WAIT_MS = 1000L

/** Tunnel MTU when the profile sets none: `DEFAULT_TUN_MTU`, SPEC.md §8. */
private const val DEFAULT_MTU = 1380

/**
 * The VPN service: builds the TUN interface, hands it to the Rust core and
 * turns the core's events into [TunnelState].
 *
 * It starts in two ways:
 * - [AndroidTunnelBackend.start] sends [ACTION_START]; the profile comes
 *   through [TunnelRuntime.profiles], never through the intent, whose extras
 *   pass through system_server.
 * - The system starts it for always-on VPN (action `android.net.VpnService`,
 *   or no intent after a restart); the profile then comes from the app's
 *   [ProfileProvider].
 *
 * Starts and stops run one at a time on [TunnelRuntime.controlDispatcher],
 * off the main thread. The service runs in the foreground with a status
 * notification while a tunnel is starting or up.
 */
public class AlphaVpnService : VpnService() {
    private class Running(val handle: Long, val name: String, val events: Job)

    // The running tunnel; read and written on the control dispatcher only.
    private var running: Running? = null

    // Counts starts and stops, on the control dispatcher only: a system start
    // that waited for the app's provider gives up if either happened meanwhile.
    private var generation = 0L

    // Guards pendingStarts and lastStartId, so that a stop on the control
    // dispatcher and a start arriving on the main thread cannot interleave.
    private val startLock = Any()

    // Starts that onStartCommand received and the control dispatcher has not
    // begun yet: while there are any, a stop leaves the service running.
    private var pendingStarts = 0

    private var lastStartId = 0

    @Volatile
    private var foreground = false

    @Volatile
    private var destroyed = false

    override fun onCreate() {
        super.onCreate()
        TunnelRuntime.service = this
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.alpha_notification_channel),
            NotificationManager.IMPORTANCE_LOW,
        )
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        // Before every start: the control dispatcher keeps the order.
        onControl { ConnectionJournal.open(applicationContext) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        synchronized(startLock) {
            lastStartId = startId
            if (action != ACTION_STOP) pendingStarts++
        }
        when (action) {
            ACTION_STOP -> onControl {
                TunnelRuntime.profiles.clear()
                finish(TunnelState.Down, reason = StopReason.REQUESTED)
            }
            ACTION_START -> {
                val profile = TunnelRuntime.profiles.take()
                // startForegroundService() requires startForeground() even
                // when there is nothing to start.
                goForeground(profile?.let { TunnelState.Connecting(it.name) } ?: TunnelRuntime.state.value)
                onControl {
                    synchronized(startLock) { pendingStarts-- }
                    when {
                        profile != null -> start(profile, bySystem = false)
                        // A later start or a stop took the profile first.
                        running == null -> finish(TunnelRuntime.state.value, tell = false)
                    }
                }
            }
            // Always-on VPN: `android.net.VpnService`, or no intent at all.
            else -> {
                goForeground(TunnelRuntime.state.value)
                onControl {
                    synchronized(startLock) { pendingStarts-- }
                    startForSystem()
                }
            }
        }
        // After the process dies the system restarts an always-on VPN by
        // itself; nothing else should come back unasked.
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        // Another VPN app took over, or the user turned the VPN off in the
        // settings. Not super.onRevoke(): finish() stops the service once the
        // tunnel is down.
        onControl {
            TunnelRuntime.profiles.clear()
            finish(TunnelState.Down, reason = StopReason.PERMISSION_REVOKED)
        }
    }

    override fun onDestroy() {
        destroyed = true
        foreground = false
        if (TunnelRuntime.service === this) TunnelRuntime.service = null
        // Destroyed with a tunnel up (the system stopped the service): stop the core as well.
        onControl {
            running?.let { old ->
                stopRunning()
                ConnectionJournal.stopped(old.name, StopReason.SERVICE_DESTROYED)
                TunnelRuntime.state.value = TunnelState.Down
            }
        }
        super.onDestroy()
    }

    /** [TunnelRuntime.stop] for the app; on the control dispatcher. */
    internal fun stopByApp() {
        finish(TunnelState.Down, reason = StopReason.REQUESTED)
    }

    private fun onControl(block: suspend () -> Unit) {
        TunnelRuntime.control.launch { block() }
    }

    /** A start by the system: asks the app for the profile. On the control dispatcher. */
    private suspend fun startForSystem() {
        if (destroyed || running != null) return
        val before = generation
        val profile = try {
            AlphaTunnel.profileProvider?.profileForSystemStart()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // The app's provider failed; its message is not ours to show.
            null
        }
        // The provider may suspend, and the control dispatcher runs other
        // work meanwhile: a tunnel the app started or a stop wins over this.
        if (destroyed || running != null || generation != before) {
            profile?.wipe()
            return
        }
        if (profile == null) {
            finish(TunnelState.Error(null, getString(R.string.alpha_error_no_profile)))
            return
        }
        start(profile, bySystem = true)
    }

    /**
     * Starts [profile], replacing a running tunnel, and wipes [profile]. On
     * the control dispatcher.
     */
    private fun start(profile: TunnelProfile, bySystem: Boolean) {
        try {
            generation++
            val name = profile.name
            if (destroyed) {
                val message = getString(R.string.alpha_error_service)
                ConnectionJournal.failed(name, message)
                TunnelRuntime.state.value = TunnelState.Error(name, message)
                return
            }
            setState(TunnelState.Connecting(name))
            // The old tunnel still runs until its interface is replaced, but
            // for the reader of the journal it ends where the new one starts.
            running?.let { ConnectionJournal.stopped(it.name, StopReason.REPLACED) }
            ConnectionJournal.started(name, bySystem)
            try {
                // Loads libalpha_android.so before there is a descriptor to lose.
                NativeBridge.ensureLoaded()
            } catch (e: LinkageError) {
                finish(TunnelState.Error(name, getString(R.string.alpha_error_native)))
                return
            }
            val json = ProfileJson.encode(profile)
            val tun = try {
                establish(profile)
            } catch (e: IllegalArgumentException) {
                // The message names the field (AppSplit, IpPrefix, the builder).
                finish(TunnelState.Error(name, e.message ?: getString(R.string.alpha_error_interface)))
                return
            } catch (e: RuntimeException) {
                finish(TunnelState.Error(name, getString(R.string.alpha_error_interface)))
                return
            }
            if (tun == null) {
                // Not prepared, or the user revoked the consent meanwhile.
                finish(TunnelState.Error(name, getString(R.string.alpha_error_no_consent)))
                return
            }
            // The new interface has replaced the old one, so stopping the old
            // tunnel only now lets no packet out unencrypted in between.
            stopRunning()
            val fd = tun.detachFd()
            val handle = try {
                // Rust owns the descriptor from here, on success and on error.
                NativeBridge.startTunnel(
                    fd, name, json, profile.privateKey, profile.peer.psk, profile.pqPrivateKey,
                )
            } catch (e: UnsatisfiedLinkError) {
                // The native function was never entered (a library without
                // it), so the descriptor is still ours to close: an open one
                // keeps a VPN that nothing serves.
                closeFd(fd)
                finish(TunnelState.Error(name, getString(R.string.alpha_error_native)))
                return
            } catch (e: IllegalArgumentException) {
                finish(TunnelState.Error(name, e.message ?: getString(R.string.alpha_error_internal)))
                return
            } catch (e: IOException) {
                // The core could not bring the tunnel up, for example the
                // name of the HTTPS server did not resolve. It has closed the
                // descriptor.
                finish(TunnelState.Error(name, e.message ?: getString(R.string.alpha_error_internal)))
                return
            } catch (e: RuntimeException) {
                finish(TunnelState.Error(name, getString(R.string.alpha_error_internal)))
                return
            }
            if (handle <= 0L) {
                finish(TunnelState.Error(name, getString(R.string.alpha_error_internal)))
                return
            }
            TunnelRuntime.handle = handle
            val events = TunnelRuntime.events.launch { readEvents(handle, name) }
            running = Running(handle, name, events)
        } finally {
            // Rust keeps its own copy of the keys; this wipes the ML-KEM seed too.
            profile.wipe()
        }
    }

    private fun closeFd(fd: Int) {
        try {
            ParcelFileDescriptor.adoptFd(fd).close()
        } catch (e: IOException) {
            // Nothing more to do with a descriptor that does not close.
        }
    }

    /** Builds and establishes the VPN interface; `null` without the user's consent. */
    private fun establish(profile: TunnelProfile): ParcelFileDescriptor? {
        val split = AppSplit.of(profile.includedApps, profile.excludedApps, packageName)
        val builder = Builder()
            .setSession(profile.name)
            .setMtu(profile.mtu ?: DEFAULT_MTU)
        for (text in profile.addresses) {
            val prefix = IpPrefix.parse(text, "interface.address")
            builder.addAddress(prefix.address, prefix.length)
        }
        for (text in profile.peer.allowedIps) {
            val prefix = IpPrefix.parse(text, "peer.allowed_ips")
            builder.addRoute(prefix.network(), prefix.length)
        }
        for (text in profile.dns) {
            builder.addDnsServer(parseIpAddress(text, "interface.dns"))
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            // Metered only when the network underneath is.
            builder.setMetered(false)
        }
        AlphaTunnel.notification.contentIntent?.let { builder.setConfigureIntent(it) }
        var added = 0
        for (app in split.apps) {
            try {
                when (split) {
                    is AppSplit.Only -> builder.addAllowedApplication(app)
                    is AppSplit.AllExcept -> builder.addDisallowedApplication(app)
                }
                added++
            } catch (e: PackageManager.NameNotFoundException) {
                // Not installed: there is no traffic of it to route.
            }
        }
        // With no allowed app left Android would route every app, this one too.
        require(split !is AppSplit.Only || added > 0) {
            "none of the apps in interface.included_apps is installed"
        }
        return builder.establish()
    }

    /** Forwards the core's events of [handle] to [TunnelRuntime.state]. */
    private suspend fun readEvents(handle: Long, name: String) {
        while (true) {
            currentCoroutineContext().ensureActive()
            val asked = System.nanoTime()
            val json = try {
                NativeBridge.nextEvent(handle, EVENT_WAIT_MS)
            } catch (e: RuntimeException) {
                null
            }
            if (json == null) {
                // A timeout, or an answer at once (an unknown handle, a JNI
                // failure) that must not turn into a busy loop.
                if (System.nanoTime() - asked < EVENT_WAIT_MS * 1_000_000 / 2) delay(EVENT_WAIT_MS)
                continue
            }
            val event = TunnelEvent.parse(json) ?: continue
            val last = withContext(TunnelRuntime.controlDispatcher) { onEvent(handle, name, event) }
            if (last) return
        }
    }

    /** Applies [event]; `true` when the tunnel [handle] is gone. On the control dispatcher. */
    private fun onEvent(handle: Long, name: String, event: TunnelEvent): Boolean {
        // Replaced or stopped meanwhile: the event is stale.
        if (running?.handle != handle) return true
        val next = TunnelRuntime.state.value.after(event, name)
        if (event is TunnelEvent.Stopped) {
            // The core ended by itself: free the handle and leave.
            finish(next)
            return true
        }
        setState(next)
        return false
    }

    /** Stops the running tunnel, if any, and frees its handle. On the control dispatcher. */
    private fun stopRunning() {
        val old = running ?: return
        running = null
        TunnelRuntime.handle = 0L
        old.events.cancel()
        try {
            NativeBridge.stopTunnel(old.handle)
        } catch (e: RuntimeException) {
            // The core reported a failure while stopping; the tunnel is gone either way.
        }
    }

    /**
     * Ends with [state]: stops the tunnel and, unless another start is
     * queued, leaves the foreground and stops the service. The journal hears
     * of it unless [tell] is `false`: the state is not new then. On the
     * control dispatcher.
     */
    private fun finish(state: TunnelState, tell: Boolean = true, reason: StopReason? = null) {
        generation++
        val old = running
        stopRunning()
        when {
            !tell -> Unit
            state is TunnelState.Error -> ConnectionJournal.failed(state.name, state.message)
            old != null -> ConnectionJournal.stopped(old.name, reason)
        }
        TunnelRuntime.state.value = state
        synchronized(startLock) {
            if (destroyed || pendingStarts > 0) return
            foreground = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            // Keeps the service if the system has already passed on a newer start.
            stopSelfResult(lastStartId)
        }
    }

    private fun setState(state: TunnelState) {
        TunnelRuntime.state.value = state
        if (foreground && !destroyed && (state is TunnelState.Connecting || state is TunnelState.Up)) {
            try {
                getSystemService(NotificationManager::class.java)
                    .notify(NOTIFICATION_ID, buildNotification(state))
            } catch (e: SecurityException) {
                // Android 13+ without the notification permission: nothing to update.
            }
        }
    }

    private fun goForeground(state: TunnelState) {
        val notification = buildNotification(state)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            foreground = true
        } catch (e: RuntimeException) {
            // Android 12+ may refuse a foreground start from the background
            // (ForegroundServiceStartNotAllowedException). The system's binding
            // to an established VPN service keeps the process alive anyway.
        }
    }

    private fun buildNotification(state: TunnelState): Notification {
        val config = AlphaTunnel.notification
        val title = when (state) {
            is TunnelState.Up -> getString(R.string.alpha_notification_connected, state.name)
            is TunnelState.Connecting -> getString(R.string.alpha_notification_connecting, state.name)
            else -> getString(R.string.alpha_notification_starting)
        }
        val icon = if (config.smallIcon != 0) config.smallIcon else R.drawable.alpha_ic_tunnel
        val stop = PendingIntent.getService(
            this,
            0,
            Intent(this, AlphaVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val disconnect = Notification.Action.Builder(
            Icon.createWithResource(this, icon),
            config.disconnectLabel ?: getString(R.string.alpha_action_disconnect),
            stop,
        ).build()
        val builder = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(icon)
            .setContentTitle(title)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .addAction(disconnect)
        config.contentIntent?.let { builder.setContentIntent(it) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // Show it at once instead of after the 10 s grace period.
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }
}
