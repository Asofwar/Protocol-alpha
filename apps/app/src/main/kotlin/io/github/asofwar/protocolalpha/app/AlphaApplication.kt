package io.github.asofwar.protocolalpha.app

import android.app.Application
import android.app.PendingIntent
import android.content.Intent
import android.widget.Toast
import android.os.SystemClock
import io.github.asofwar.protocolalpha.BuildConfig
import io.github.asofwar.protocolalpha.tunnel.AlphaTunnel
import io.github.asofwar.protocolalpha.tunnel.AndroidTunnelBackend
import io.github.asofwar.protocolalpha.tunnel.NativeProfileCodec
import io.github.asofwar.protocolalpha.tunnel.NotificationConfig
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.FileTunnelStore
import io.github.asofwar.protocolalpha.ui.JsonSettingsStore
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.toRules
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch

/**
 * Process-wide objects. They are built here rather than in the activity
 * because Android may start the VPN service with no activity at all
 * (always-on VPN, after a reboot): [AlphaTunnel.configure] must run first.
 * The auto-tunnel service, the boot receiver and the quick-settings tile use
 * them too.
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

    private lateinit var backend: AndroidTunnelBackend

    /** The tunnel that an update of the app interrupts; [BootReceiver] brings it back. */
    internal lateinit var interrupted: InterruptedTunnel
        private set

    // The controller's work: the main thread, as the screens that share its
    // state; a failure of one job does not cancel the others.
    internal val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    internal val invitations = InvitationInbox()

    internal fun offerInvitation(ticket: ProfileInvitation?) {
        if (ticket == null || !invitations.offer(ticket)) {
            val error = if (ticket == null) Strings.INVITE_INVALID else Strings.INVITE_BUSY
            Toast.makeText(this, error, Toast.LENGTH_LONG).show()
            return
        }
        scope.launch {
            delay(600_000L)
            invitations.dismiss(ticket)
        }
    }

    internal fun receiveInvitation(ticket: ProfileInvitation) {
        if (!invitations.take(ticket)) return
        scope.launch {
            try {
                val result = withContext(Dispatchers.IO) { ticket.receive() }
                if (result is ProfileFile.Result.Text) {
                    controller.importProfile(result.text, ticket.domain.substringBefore(':'))
                } else {
                    Toast.makeText(this@AlphaApplication, Strings.INVITE_FAILED, Toast.LENGTH_LONG).show()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Transport errors can include sensitive message bodies.
                Toast.makeText(this@AlphaApplication, Strings.INVITE_FAILED, Toast.LENGTH_LONG).show()
            } finally {
                ticket.clear()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        val codec = NativeProfileCodec()
        val store = FileTunnelStore(
            storage = FileBlobStorage(File(noBackupFilesDir, TUNNELS_DIR)),
            cipher = KeystoreSecretCipher(),
            codec = codec,
        )
        val settings = JsonSettingsStore(FileBlobStorage(File(noBackupFilesDir, SETTINGS_DIR)))
        backend = AndroidTunnelBackend(this)
        val updates = UpdatePrefs(this, BuildConfig.VERSION_NAME)
        interrupted = InterruptedTunnel(updates) { ApkInstaller.isPending(this) }
        platform = AndroidPlatformServices(this, backend, scope, updates, interrupted)
        controller = AppController(scope, store, backend, codec, settings, platform)
        AlphaTunnel.configure(
            provider = LastTunnelProvider(store, settings),
            notification = NotificationConfig(contentIntent = openAppIntent()),
        )
        // Whatever started the process (the launcher, a restart by the system,
        // the tile), auto-tunneling runs while it is on. Without the VPN
        // consent this starts nothing and asks nothing.
        AutoTunnelService.sync(this, settings.settings.value.autoTunnel.enabled)
        TunnelWidget.observe(this)
        scope.launch {
            combine(controller.tunnelState, controller.tunnels, ::runningTunnelId)
                .distinctUntilChanged()
                .collect(interrupted::onRunning)
        }
        registerActivityLifecycleCallbacks(platform.visibility)
        UpdateJob.sync(this, updates.automatic)
    }

    /** Brings the app to the front, as its launcher icon does; for notifications and the tile. */
    internal fun openAppIntent(): PendingIntent {
        val intent = Intent(this, MainActivity::class.java)
            .setAction(Intent.ACTION_MAIN)
            .addCategory(Intent.CATEGORY_LAUNCHER)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE)
    }

    /**
     * Runs auto-tunneling until cancelled; the auto-tunnel service calls it.
     * Inputs are the process-wide network monitor, the stored settings and
     * tunnels, the backend's state and the user's manual toggles.
     */
    internal suspend fun runAutoTunnel() {
        val runner = AutoTunnelRunner(
            clock = SystemClock::elapsedRealtime,
            actions = object : AutoTunnelRunner.Actions {
                override suspend fun start(tunnelId: String): Boolean = startStoredTunnel(tunnelId)

                override suspend fun stop() = backend.stop()
            },
        )
        runner.run(
            networks = platform.networks,
            config = combine(controller.settings, controller.tunnels) { settings, tunnels ->
                AutoTunnelRunner.Config(settings.autoTunnel.toSettings(), tunnels.toRules())
            },
            running = combine(controller.tunnelState, controller.tunnels, ::runningTunnelId),
            manualToggles = platform.manualToggles,
        )
    }

    /**
     * Starts stored tunnel [id] without asking the user anything, for
     * auto-tunneling and the boot receiver. False when the profile cannot be
     * read or the backend refused at once (no VPN consent).
     */
    internal suspend fun startStoredTunnel(id: String): Boolean {
        val profile = try {
            controller.store.load(id)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // A deleted tunnel or a damaged file; the next event tries again.
            return false
        }
        try {
            backend.start(profile)
        } finally {
            profile.wipe()
        }
        // start() reports a refusal through the state before it returns.
        return backend.state.value !is TunnelState.Error
    }

    /**
     * Stops the tunnel as the app's switch does: by hand, so auto-tunneling
     * holds off until the next network. For the tile.
     */
    internal fun stopTunnelByHand() {
        scope.launch {
            backend.stop()
            platform.onManualToggle(null)
        }
    }

    private companion object {
        const val TUNNELS_DIR = "tunnels"
        const val SETTINGS_DIR = "settings"
    }
}
