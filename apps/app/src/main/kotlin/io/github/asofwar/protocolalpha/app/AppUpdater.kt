package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.tunnel.AppUpdate
import io.github.asofwar.protocolalpha.tunnel.AppUpdateException
import io.github.asofwar.protocolalpha.tunnel.AppUpdateProblem
import io.github.asofwar.protocolalpha.tunnel.AppUpdates
import io.github.asofwar.protocolalpha.ui.UpdateInfo
import io.github.asofwar.protocolalpha.ui.UpdatePhase
import io.github.asofwar.protocolalpha.ui.UpdateProblem
import io.github.asofwar.protocolalpha.ui.Updater
import java.io.File
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext

/** What [AppUpdater] remembers from one process to the next. */
internal interface UpdateMemory {
    /** The user's setting. */
    var automatic: Boolean

    /** Last successful check, milliseconds since the epoch. */
    var checkedMs: Long?

    /** The newer version it found. */
    var available: String?

    /** [available] needs newer servers. */
    var serversFirst: Boolean

    /** A version whose installation failed; it is not installed by itself again. */
    var failed: String?

    /** The version the user got a notification about. */
    var told: String?

    /** How many installations of [available] in the background began and never ended. */
    var stopped: Int
}

/** How an installation went. After a success this process is gone. */
internal enum class InstallResult {
    /** Android asks the user first; what they decide is up to them. */
    ASKED,

    /** The user, or Android for them, said no. */
    CANCELLED,

    /** There is no room for the new version. */
    NO_SPACE,

    /** Android refused the APK. */
    FAILED,
}

/** Hands an APK to Android. */
internal interface AppInstaller {
    /** Android would install a new version of this app without asking the user. */
    val isSilent: Boolean

    /**
     * Installs [apk] over this app. Without [mayAsk] the user never sees a
     * dialog: where Android wants one, nothing is installed.
     */
    suspend fun install(apk: File, mayAsk: Boolean): InstallResult
}

/** What goes on around the app while it looks for a new version by itself. */
internal data class Surroundings(
    /** A tunnel is up or starts. */
    val tunnelActive: Boolean,
    /** The app is on the screen. */
    val appVisible: Boolean,
    /** Traffic costs money. */
    val metered: Boolean,
)

/**
 * [Updater] on Android (docs/updates.md): the Rust core finds and checks the
 * new version, Android installs it. Android itself makes sure that the APK
 * has the certificate of this app and is not older.
 *
 * One thing at a time: a call while another one works does nothing.
 */
internal class AppUpdater(
    installed: String,
    private val updates: AppUpdates,
    private val installer: AppInstaller,
    private val memory: UpdateMemory,
    /** Where the APK lies between the download and the installation. */
    private val file: File,
    /** Opens the web page with the releases. */
    private val browse: () -> Unit,
    /** The user changed the setting. */
    private val onAutomatic: (Boolean) -> Unit,
    private val now: () -> Long = System::currentTimeMillis,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : Updater {
    private val state = MutableStateFlow(
        UpdateInfo(
            installed = installed,
            available = memory.available,
            automatic = memory.automatic,
            checkedMs = memory.checkedMs,
            serversFirst = memory.serversFirst,
            reopens = false,
        ),
    )
    private val working = Mutex()

    // The last answer of the server in this process.
    private var newest: AppUpdate? = null

    override val info: StateFlow<UpdateInfo?> = state.asStateFlow()

    override suspend fun check() = work { look() }

    override suspend fun install() = work {
        val update = newest ?: look() ?: return@work
        fetchAndInstall(update, mayAsk = true) { true }
    }

    override suspend fun setAutomatic(on: Boolean) {
        memory.automatic = on
        state.update { it.copy(automatic = on) }
        onAutomatic(on)
    }

    override suspend fun openPage() = browse()

    /** The app came to the screen: looks for a new version if the last look is long ago. */
    suspend fun onVisible() {
        val last = memory.checkedMs
        // The clock may have been set back.
        val isRecent = last != null && now() - last in 0 until RECENT_MS
        if (memory.automatic && !isRecent) check()
    }

    /**
     * Looks for a new version while nobody asks for it, and installs it if that
     * disturbs nobody ([Step]). Returns the version to tell the user about.
     */
    suspend fun runInBackground(around: () -> Surroundings): String? {
        if (!memory.automatic) return null
        var tell: String? = null
        work {
            val update = look() ?: return@work
            when (step(update, around())) {
                Step.WAIT -> {}
                Step.TELL -> tell = update.version
                Step.INSTALL -> if (!installQuietly(update, around)) {
                    // It would go the same way next time: no second download
                    // for nothing, the user has to see to it.
                    memory.failed = memory.available
                    tell = memory.failed?.takeIf { it != memory.told }
                }
            }
        }
        tell?.let { memory.told = it }
        return tell
    }

    /** Installs [update] without the user; false when that cannot work without them. */
    private suspend fun installQuietly(update: AppUpdate, around: () -> Surroundings): Boolean {
        // The network goes away, it takes longer than Android allows, or the
        // process dies: nobody may be left to count it afterwards.
        memory.stopped++
        try {
            val result = fetchAndInstall(update, mayAsk = false) { version ->
                // The download took its time.
                isQuiet(version, around())
            }
            ended()
            // After a success this process is gone. Android reports the "no" of
            // Play Protect as if the user had said it.
            return result == null
        } catch (e: AppUpdateException) {
            // Stopped in the middle, a download still fails in its own way.
            currentCoroutineContext().ensureActive()
            ended()
            if (e.problem != AppUpdateProblem.DISK) throw e
            state.update { it.copy(problem = problemOf(e.problem)) }
            return false
        }
    }

    /** The installation that [installQuietly] counted came to an end. */
    private fun ended() {
        memory.stopped = (memory.stopped - 1).coerceAtLeast(0)
    }

    /** An installation failed after [AppInstaller.install] had returned. */
    fun onLateFailure(result: InstallResult) {
        settle(result, memory.available)
    }

    internal enum class Step {
        /** Later, or never: the user knows already. */
        WAIT,

        /** Tell the user that there is a new version. */
        TELL,

        /** Install it now. */
        INSTALL,
    }

    internal fun step(update: AppUpdate, around: Surroundings): Step = when {
        // The screens say it.
        around.appVisible -> Step.WAIT
        isQuiet(update, around) && memory.stopped < MAX_STOPPED -> Step.INSTALL
        memory.told == update.version -> Step.WAIT
        else -> Step.TELL
    }

    /** Installing [update] now would neither need nor disturb anybody. */
    private fun isQuiet(update: AppUpdate, around: Surroundings): Boolean =
        update.automatic && installer.isSilent && memory.failed != update.version &&
            !around.appVisible && !around.tunnelActive && !around.metered

    /** Runs [block] unless something runs already, and says how it went. */
    private suspend fun work(block: suspend () -> Unit) {
        if (!working.tryLock()) return
        try {
            state.update { it.copy(problem = null) }
            block()
        } catch (e: AppUpdateException) {
            state.update { it.copy(problem = problemOf(e.problem)) }
        } finally {
            state.update { it.copy(phase = UpdatePhase.IDLE, progress = null) }
            working.unlock()
        }
    }

    private suspend fun look(): AppUpdate? {
        state.update { it.copy(phase = UpdatePhase.CHECKING) }
        val update = withContext(io) { updates.newest() }
        remember(update)
        return update
    }

    private fun remember(update: AppUpdate?) {
        newest = update
        val at = now()
        val serversFirst = update?.automatic == false
        if (update?.version != memory.available) memory.stopped = 0
        memory.checkedMs = at
        memory.available = update?.version
        memory.serversFirst = serversFirst
        state.update { it.copy(available = update?.version, checkedMs = at, serversFirst = serversFirst) }
    }

    /**
     * Downloads the newest version, [expected] as far as is known, and installs
     * it if [isRight] still agrees then. Null when it came to no installation.
     */
    private suspend fun fetchAndInstall(
        expected: AppUpdate,
        mayAsk: Boolean,
        isRight: (AppUpdate) -> Boolean,
    ): InstallResult? {
        try {
            val update = download(expected.size)
            remember(update)
            if (update == null || !isRight(update)) return null
            state.update { it.copy(phase = UpdatePhase.INSTALLING, progress = null) }
            val result = installer.install(file, mayAsk)
            settle(result, update.version)
            return result
        } finally {
            file.delete()
        }
    }

    private fun settle(result: InstallResult, version: String?) {
        val problem = problemOf(result) ?: return
        // Room can be made; an APK that Android refused stays refused.
        if (result == InstallResult.FAILED) memory.failed = version
        state.update { it.copy(problem = problem) }
    }

    private suspend fun download(size: Long): AppUpdate? = coroutineScope {
        state.update { it.copy(phase = UpdatePhase.DOWNLOADING, progress = 0) }
        val progress = launch {
            while (true) {
                delay(PROGRESS_MS)
                val percent = (file.length() * 100 / size.coerceAtLeast(1)).coerceIn(0, 100).toInt()
                state.update { it.copy(progress = percent) }
            }
        }
        try {
            withContext(io) { updates.download(file) }
        } finally {
            progress.cancel()
        }
    }

    private companion object {
        /** A check this young is not repeated when the app comes to the screen. */
        const val RECENT_MS = 6 * 60 * 60 * 1000L

        /** How often the progress of a download is looked at. */
        const val PROGRESS_MS = 300L

        /** After so many interruptions a version is no longer tried in the background. */
        const val MAX_STOPPED = 3

        fun problemOf(problem: AppUpdateProblem): UpdateProblem = when (problem) {
            AppUpdateProblem.NETWORK -> UpdateProblem.NETWORK
            AppUpdateProblem.MISSING -> UpdateProblem.MISSING
            AppUpdateProblem.REFUSED -> UpdateProblem.REFUSED
            AppUpdateProblem.DISK -> UpdateProblem.DISK
            AppUpdateProblem.OTHER -> UpdateProblem.OTHER
        }

        fun problemOf(result: InstallResult): UpdateProblem? = when (result) {
            InstallResult.ASKED, InstallResult.CANCELLED -> null
            InstallResult.NO_SPACE -> UpdateProblem.DISK
            InstallResult.FAILED -> UpdateProblem.INSTALL
        }
    }
}
