package io.github.asofwar.protocolalpha.tunnel

import android.content.Context
import io.github.asofwar.protocolalpha.tunnel.api.JournalException
import io.github.asofwar.protocolalpha.tunnel.api.JournalPage
import java.io.File
import org.json.JSONObject

/** The callback that ended a running tunnel, recorded without guessing who triggered it. */
internal enum class StopReason(val code: String) {
    REQUESTED("requested"),
    REPLACED("replaced"),
    PERMISSION_REVOKED("permission_revoked"),
    SERVICE_DESTROYED("service_destroyed"),
}

/**
 * The connection journal of the process (`crates/alpha-android`,
 * `journal.rs`; ROADMAP.md T-27), a file in the app's private storage. The
 * core notes how a connection goes; this adds what only the app knows: the
 * start, the stop and a tunnel the system refused.
 *
 * Every call may touch the disk: never on the main thread. The journal must
 * not stand in the way of a tunnel, so what cannot be noted is left out.
 */
internal object ConnectionJournal {
    // Not in a backup: it holds the addresses of the servers.
    private const val FILE = "connection-journal"

    @Volatile
    private var opened = false

    /** Opens the journal, once per process. `false` without the native library. */
    fun open(context: Context): Boolean {
        if (opened) return true
        opened = quietly { NativeBridge.openJournal(File(context.noBackupFilesDir, FILE).path) } != null
        return opened
    }

    /** The user, or the system by itself ([bySystem]), started [tunnel]. */
    fun started(tunnel: String, bySystem: Boolean) =
        note(tunnel, JSONObject().put("code", "start").put("restored", bySystem))

    /** [tunnel] ended or did not start because of [error], the text of the error state. */
    fun failed(tunnel: String?, error: String) =
        note(tunnel, JSONObject().put("code", "failed").put("error", error))

    /** [tunnel] was stopped. */
    fun stopped(tunnel: String, reason: StopReason? = null) =
        note(tunnel, JSONObject().put("code", "stopped").apply {
            if (reason != null) put("reason", reason.code)
        })

    /** What changed after [after]. Throws [JournalException] with [unreadable]. */
    fun read(after: Long, unreadable: String): JournalPage =
        quietly { NativeBridge.readJournal(after) }?.let(JournalPage::parse) ?: throw JournalException(unreadable)

    /** Forgets every entry. */
    fun clear() {
        quietly { NativeBridge.clearJournal() }
    }

    private fun note(tunnel: String?, event: JSONObject) {
        if (opened) quietly { NativeBridge.noteJournal(tunnel, event.toString()) }
    }

    /** The result of [call], or `null` when the library is missing or fails. */
    private fun <T> quietly(call: () -> T): T? =
        try {
            call()
        } catch (_: LinkageError) {
            null
        } catch (_: RuntimeException) {
            null
        }
}
