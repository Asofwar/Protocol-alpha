package io.github.asofwar.protocolalpha.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import io.github.asofwar.protocolalpha.R
import io.github.asofwar.protocolalpha.tunnel.R as TunnelR
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch

/**
 * Looks for a new version twice a day ([AppUpdater.runInBackground]). Android
 * picks the moment, also when the app is not open.
 */
class UpdateJob : JobService() {
    private var work: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        val app = application as AlphaApplication
        work = app.scope.launch {
            app.platform.updateInBackground()?.let { version -> UpdateNotice.show(app, version) }
            // Android has ended a stopped job itself.
            ensureActive()
            jobFinished(params, false)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        // A download that runs already ends by itself, without the network.
        work?.cancel()
        return true
    }

    internal companion object {
        private const val ID = 1
        private const val PERIOD_MS = 12 * 60 * 60 * 1000L

        /** Has the job run while [enabled]. */
        fun sync(context: Context, enabled: Boolean) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            if (!enabled) {
                scheduler.cancel(ID)
                return
            }
            // Scheduling it anew would begin the period again.
            if (scheduler.getPendingJob(ID) != null) return
            scheduler.schedule(
                JobInfo.Builder(ID, ComponentName(context, UpdateJob::class.java))
                    .setPeriodic(PERIOD_MS)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(true)
                    .build(),
            )
        }
    }
}

/** The notification about a new version that the app could not install by itself. */
internal object UpdateNotice {
    private const val CHANNEL_ID = "alpha_updates"

    // 1 is the VPN service, 2 auto-tunneling.
    private const val NOTIFICATION_ID = 3

    /** Says that [version] is there. Android drops it silently if the user allows no notifications. */
    fun show(app: AlphaApplication, version: String) {
        val manager = app.getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, app.getString(R.string.update_channel), NotificationManager.IMPORTANCE_LOW),
        )
        val notification = Notification.Builder(app, CHANNEL_ID)
            .setSmallIcon(TunnelR.drawable.alpha_ic_tunnel)
            .setContentTitle(app.getString(R.string.update_notification_title, version))
            .setContentText(app.getString(R.string.update_notification_text))
            .setContentIntent(app.openAppIntent())
            .setAutoCancel(true)
            .build()
        manager.notify(NOTIFICATION_ID, notification)
    }

    /** Takes it away: the user opened the app, or the new version is installed. */
    fun cancel(context: Context) {
        context.getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
    }
}
