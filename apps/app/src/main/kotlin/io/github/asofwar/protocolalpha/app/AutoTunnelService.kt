package io.github.asofwar.protocolalpha.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.util.Log
import io.github.asofwar.protocolalpha.R
import io.github.asofwar.protocolalpha.tunnel.R as TunnelR
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Auto-tunneling while the app is not on screen (ROADMAP T-20.3b), the way WG
 * Tunnel does it: a foreground service with its own notification that runs
 * [AutoTunnelRunner] on the process-wide [NetworkMonitor] and starts and
 * stops tunnels through the same store and backend as the screens. It runs
 * while auto-tunneling is on, also when no tunnel is up (on a trusted Wi-Fi
 * it waits for the next network), which is why the VPN service cannot host
 * it: that one ends with its tunnel.
 *
 * The foreground service type is `systemExempted`, like the VPN service's:
 * Android 14+ allows it to an app the user has accepted as a VPN
 * (`VpnService.prepare`, the ACTIVATE_VPN app op), and the same app op
 * exempts such an app from the Android 12+ limits on starting foreground
 * services from the background, so this service may start the VPN service
 * on a network change, after a boot or after an update. Without the consent
 * auto-tunneling could not start a tunnel anyway, so [sync] starts nothing
 * then. `specialUse`, which WG Tunnel needs for its tunnels without a
 * VpnService, would add a permission and a Google Play review; Google Play
 * asks no declaration for `systemExempted`.
 *
 * `START_STICKY`: Android recreates the service when it ended the process
 * for memory; a force stop by the user ends it until the app is opened again.
 */
class AutoTunnelService : Service() {
    // Runs the engine; created by the first start command, cancelled in onDestroy.
    private var scope: CoroutineScope? = null

    override fun onCreate() {
        super.onCreate()
        active = true
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.auto_tunnel_channel),
            NotificationManager.IMPORTANCE_LOW,
        )
        getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Every start through startForegroundService() needs startForeground(),
        // a repeated one too.
        if (!goForeground()) {
            stopSelf()
            return START_NOT_STICKY
        }
        val app = application as AlphaApplication
        if (!app.controller.settings.value.autoTunnel.enabled) {
            // A restart by the system after the user turned auto-tunneling off.
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        if (scope == null) {
            val next = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
            scope = next
            next.launch { app.runAutoTunnel() }
        }
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        scope?.cancel()
        scope = null
        active = false
        super.onDestroy()
    }

    /** Enters the foreground; false when Android refuses (the VPN consent is gone). */
    private fun goForeground(): Boolean {
        val notification = buildNotification()
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            true
        } catch (e: RuntimeException) {
            // ForegroundServiceTypeNotAllowedException (a SecurityException),
            // or ForegroundServiceStartNotAllowedException.
            false
        }
    }

    private fun buildNotification(): Notification {
        val app = application as AlphaApplication
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(TunnelR.drawable.alpha_ic_tunnel)
            .setContentTitle(getString(R.string.auto_tunnel_notification_title))
            .setContentText(getString(R.string.auto_tunnel_notification_text))
            .setContentIntent(app.openAppIntent())
            .setCategory(Notification.CATEGORY_SERVICE)
            .setOngoing(true)
            .setShowWhen(false)
            .build()
    }

    internal companion object {
        private const val CHANNEL_ID = "alpha_auto_tunnel"

        // The VPN service's notification is 1.
        private const val NOTIFICATION_ID = 2

        // Between onCreate and onDestroy; spares repeated starts.
        @Volatile
        private var active = false

        /**
         * Starts or stops the service to match [enabled]. Returns false when it
         * should run but cannot: the user has not accepted this app's VPN (or
         * another VPN app took over), or Android refused the start.
         */
        fun sync(context: Context, enabled: Boolean): Boolean {
            val intent = Intent(context, AutoTunnelService::class.java)
            if (!enabled) {
                context.stopService(intent)
                return true
            }
            if (active) return true
            if (VpnService.prepare(context) != null) {
                Log.w(LOG_TAG, "auto-tunneling not started: no permission to create a network tunnel")
                return false
            }
            return try {
                context.startForegroundService(intent)
                true
            } catch (e: IllegalStateException) {
                // ForegroundServiceStartNotAllowedException is one.
                Log.w(LOG_TAG, "Android refused to start auto-tunneling: ${e.javaClass.simpleName}")
                false
            } catch (e: SecurityException) {
                Log.w(LOG_TAG, "Android refused to start auto-tunneling: ${e.javaClass.simpleName}")
                false
            }
        }

        /** Tag of the log lines, readable with `adb logcat -s AlphaAutoTunnel`. */
        private const val LOG_TAG = "AlphaAutoTunnel"
    }
}
