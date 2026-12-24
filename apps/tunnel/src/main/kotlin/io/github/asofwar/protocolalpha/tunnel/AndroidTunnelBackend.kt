package io.github.asofwar.protocolalpha.tunnel

import android.content.Context
import android.content.Intent
import android.net.VpnService
import io.github.asofwar.protocolalpha.tunnel.api.ExitChecker
import io.github.asofwar.protocolalpha.tunnel.api.ExitInfo
import io.github.asofwar.protocolalpha.tunnel.api.JournalException
import io.github.asofwar.protocolalpha.tunnel.api.JournalPage
import io.github.asofwar.protocolalpha.tunnel.api.JournalSource
import io.github.asofwar.protocolalpha.tunnel.api.TunnelBackend
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.tunnel.api.TunnelStats
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * [TunnelBackend] on Android: runs the tunnel in [AlphaVpnService] with the
 * Rust core. All instances in a process share one tunnel and one [state], so
 * a tunnel started by the system (always-on VPN) shows up here as well.
 *
 * The user must have allowed the VPN first: launch [consentIntent] when it
 * is not `null`.
 */
public class AndroidTunnelBackend(context: Context) : TunnelBackend, ExitChecker, JournalSource {
    private val context: Context = context.applicationContext

    override val state: StateFlow<TunnelState> = TunnelRuntime.state.asStateFlow()

    /**
     * The system dialog that asks the user to allow this app's VPN, or `null`
     * when it is allowed. Launch it, for example with
     * `ActivityResultContracts.StartActivityForResult`, and call [start] after
     * `RESULT_OK`. It also returns a dialog when another app's VPN is the
     * current one.
     */
    public fun consentIntent(): Intent? = VpnService.prepare(context)

    override suspend fun start(profile: TunnelProfile) {
        val name = profile.name
        if (VpnService.prepare(context) != null) {
            fail(name, context.getString(R.string.alpha_error_no_consent))
            return
        }
        // The service takes its own copy from the holder and wipes it; the
        // caller may wipe `profile` as soon as this returns.
        TunnelRuntime.profiles.put(profile.copy())
        TunnelRuntime.state.value = TunnelState.Connecting(name)
        val intent = Intent(context, AlphaVpnService::class.java).setAction(ACTION_START)
        try {
            context.startForegroundService(intent)
        } catch (e: IllegalStateException) {
            // ForegroundServiceStartNotAllowedException (Android 12+, app in
            // the background) is one of these.
            failStart(name)
        } catch (e: SecurityException) {
            failStart(name)
        }
    }

    override suspend fun stop() {
        TunnelRuntime.stop()
    }

    override suspend fun checkExit(name: String, ipv6: Boolean): ExitInfo? = withContext(Dispatchers.IO) {
        // Use the IO pool: a stop or switch must not wait behind this check.
        ExitJson.check(name, ipv6, { TunnelRuntime.handle }, { (state.value as? TunnelState.Up)?.name }) { id, family ->
            try {
                NativeBridge.checkExit(id, family)
            } catch (_: RuntimeException) {
                null
            }
        }
    }

    override fun stats(): TunnelStats {
        val handle = TunnelRuntime.handle
        if (handle == 0L) return TunnelStats.EMPTY
        val json = try {
            NativeBridge.tunnelStats(handle)
        } catch (e: RuntimeException) {
            null
        }
        return json?.let(StatsJson::parse) ?: TunnelStats.EMPTY
    }

    override suspend fun readJournal(after: Long): JournalPage = withContext(Dispatchers.IO) {
        ConnectionJournal.open(context)
        ConnectionJournal.read(after, context.getString(R.string.alpha_error_journal))
    }

    override suspend fun clearJournal() {
        withContext(Dispatchers.IO) {
            if (!ConnectionJournal.open(context)) {
                throw JournalException(context.getString(R.string.alpha_error_journal))
            }
            ConnectionJournal.clear()
        }
    }

    private fun failStart(name: String) {
        TunnelRuntime.profiles.clear()
        fail(name, context.getString(R.string.alpha_error_service))
    }

    /** The service was not even started: nobody else tells the state and the journal. */
    private fun fail(name: String, message: String) {
        TunnelRuntime.state.value = TunnelState.Error(name, message)
        TunnelRuntime.control.launch {
            ConnectionJournal.open(context)
            ConnectionJournal.failed(name, message)
        }
    }
}
