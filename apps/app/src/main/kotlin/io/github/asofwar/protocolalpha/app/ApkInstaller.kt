package io.github.asofwar.protocolalpha.app

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** The result of [work], or the one that its exception means. */
internal suspend fun outcomeOf(work: suspend () -> InstallResult): InstallResult = try {
    work()
} catch (e: CancellationException) {
    // A RuntimeException too, but nobody refused anything.
    throw e
} catch (e: IOException) {
    InstallResult.NO_SPACE
} catch (e: RuntimeException) {
    // SecurityException: the owner of the device forbids installations.
    // IllegalStateException: Android ended the session.
    InstallResult.FAILED
}

/**
 * [AppInstaller] over Android's own [PackageInstaller]. Android 12 and newer
 * update an app without a dialog when the app updates itself and the user has
 * once allowed it to install apps; otherwise a dialog of Android asks, the
 * first time for that permission as well.
 */
internal class ApkInstaller(
    private val context: Context,
    /**
     * Shows an activity of Android once the app is on the screen: from the
     * background Android 10 and newer start none, and do not say so. False
     * when it could not start.
     */
    private val show: suspend (Intent) -> Boolean,
    /** An installation begins; it may end this process. */
    private val onBegin: () -> Unit,
    /** An installation failed after the user had been asked. */
    private val onLateFailure: (InstallResult) -> Unit,
) : AppInstaller {
    private class Attempt(val session: Int) {
        val status = CompletableDeferred<Intent>()
    }

    private val packages: PackageInstaller = context.packageManager.packageInstaller

    // Written and read on the main thread only.
    private var attempt: Attempt? = null

    override val isSilent: Boolean
        get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && context.packageManager.canRequestPackageInstalls()

    override suspend fun install(apk: File, mayAsk: Boolean): InstallResult = try {
        outcomeOf {
            val session = withContext(Dispatchers.IO) {
                // After a success nobody is left to delete the APK, and Android has its copy.
                write(apk).also { apk.delete() }
            }
            val current = Attempt(session)
            attempt = current
            onBegin()
            packages.openSession(session).use { it.commit(statusOf(session)) }
            // No answer is no success either: that would have ended this process.
            val status = withTimeoutOrNull(ANSWER_MS) { current.status.await() }
            val result = if (status == null) InstallResult.FAILED else resultOf(status)
            if (status != null && result == InstallResult.ASKED && (!mayAsk || !ask(status))) {
                packages.abandonSession(session)
            }
            result
        }
    } finally {
        // What Android says from now on is for onLateFailure.
        attempt = null
    }

    /** What [UpdateReceiver] got. */
    fun onStatus(status: Intent) {
        val session = status.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        val waits = attempt?.takeIf { it.session == session }?.status?.complete(status) == true
        if (!waits) onLateFailure(resultOf(status))
    }

    /** Copies [apk] into a new session and returns its id. */
    private fun write(apk: File): Int {
        // What earlier attempts left; Android allows only so many sessions.
        for (old in packages.mySessions) packages.abandonSession(old.sessionId)
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(context.packageName)
        params.setSize(apk.length())
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        val id = packages.createSession(params)
        packages.openSession(id).use { session ->
            session.openWrite("app.apk", 0, apk.length()).use { out ->
                apk.inputStream().use { it.copyTo(out) }
                session.fsync(out)
            }
        }
        return id
    }

    private fun statusOf(session: Int) = PendingIntent.getBroadcast(
        context,
        session,
        Intent(context, UpdateReceiver::class.java),
        // Android adds the status to the intent, so it must be mutable; it
        // names its receiver, which nobody else can reach.
        PendingIntent.FLAG_UPDATE_CURRENT or
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0,
    ).intentSender

    private suspend fun ask(status: Intent): Boolean {
        val question = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            status.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
        } else {
            @Suppress("DEPRECATION")
            status.getParcelableExtra(Intent.EXTRA_INTENT)
        }
        return question != null && show(question)
    }

    private fun resultOf(status: Intent): InstallResult =
        when (status.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> InstallResult.ASKED
            // A success ends this process, so this one belongs to the past.
            PackageInstaller.STATUS_SUCCESS, PackageInstaller.STATUS_FAILURE_ABORTED -> InstallResult.CANCELLED
            PackageInstaller.STATUS_FAILURE_STORAGE -> InstallResult.NO_SPACE
            else -> InstallResult.FAILED
        }

    internal companion object {
        /** Android compiles the app during an installation; that takes minutes on a slow phone. */
        private const val ANSWER_MS = 10 * 60 * 1000L

        /** An installation has not ended, for example because Android waits for the user. */
        fun isPending(context: Context): Boolean = context.packageManager.packageInstaller.mySessions.isNotEmpty()
    }
}

/** Gets the status of an installation from Android. Not exported. */
class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        (context.applicationContext as AlphaApplication).platform.installer.onStatus(intent)
    }
}
