package io.github.asofwar.protocolalpha.app

import android.app.Application
import android.app.PendingIntent
import android.content.Intent
import io.github.asofwar.protocolalpha.tunnel.AlphaTunnel
import io.github.asofwar.protocolalpha.tunnel.AndroidTunnelBackend
import io.github.asofwar.protocolalpha.tunnel.NativeProfileCodec
import io.github.asofwar.protocolalpha.tunnel.NotificationConfig
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.FileTunnelStore
import io.github.asofwar.protocolalpha.ui.JsonSettingsStore
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/**
 * Process-wide objects. They are built here rather than in the activity
 * because Android may start the VPN service with no activity at all
 * (always-on VPN, after a reboot): [AlphaTunnel.configure] must run first.
 *
 * Files live under `noBackupFilesDir`, which no backup or device transfer
 * copies; the profile key stays in the Android Keystore.
 */
class AlphaApplication : Application() {
    /** State and actions behind the screens; survives activity recreation. */
    lateinit var controller: AppController
        private set

    /** Android side of the screens; the activity attaches to it. */
    internal lateinit var platform: AndroidPlatformServices
        private set

    // The controller's work: the main thread, as the screens that share its
    // state; a failure of one job does not cancel the others.
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onCreate() {
        super.onCreate()
        val codec = NativeProfileCodec()
        val store = FileTunnelStore(
            storage = FileBlobStorage(File(noBackupFilesDir, TUNNELS_DIR)),
            cipher = KeystoreSecretCipher(),
            codec = codec,
        )
        val settings = JsonSettingsStore(FileBlobStorage(File(noBackupFilesDir, SETTINGS_DIR)))
        val backend = AndroidTunnelBackend(this)
        platform = AndroidPlatformServices(this, backend)
        controller = AppController(scope, store, backend, codec, settings, platform)
        AlphaTunnel.configure(
            provider = LastTunnelProvider(store, settings),
            notification = NotificationConfig(contentIntent = openAppIntent()),
        )
    }

    /** Brings the app to the front, as its launcher icon does; for the notification. */
    private fun openAppIntent(): PendingIntent {
        val intent = Intent(this, MainActivity::class.java)
            .setAction(Intent.ACTION_MAIN)
            .addCategory(Intent.CATEGORY_LAUNCHER)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE)
    }

    private companion object {
        const val TUNNELS_DIR = "tunnels"
        const val SETTINGS_DIR = "settings"
    }
}
