package io.github.asofwar.protocolalpha.ui

import kotlinx.coroutines.flow.StateFlow

/** What an [Updater] does right now. */
enum class UpdatePhase {
    /** Nothing. */
    IDLE,

    /** It asks for the newest version. */
    CHECKING,

    /** It downloads the new version. */
    DOWNLOADING,

    /** The installation starts; the app is about to close. */
    INSTALLING,

    /** The new version runs already, the installer cleans up. */
    FINISHING,
}

/** Why the last check or installation failed. */
enum class UpdateProblem {
    /** No connection to the server, or it broke. */
    NETWORK,

    /** The server has no word about new versions. */
    MISSING,

    /** What came is not what the developers signed. */
    REFUSED,

    /** The new version could not be written to the disk. */
    DISK,

    /** The app did not close, so its files could not be replaced. */
    APP_OPEN,

    /** Another program is being installed. */
    BUSY,

    /** The installer failed; the old version is still there. */
    INSTALL,

    /** Something that this version of the app has no words for. */
    OTHER,
}

/** What is known about new versions of the app (docs/updates.md). */
data class UpdateInfo(
    /** The installed version. */
    val installed: String,
    /** The newer version, if the last check found one. */
    val available: String? = null,
    /** The user's setting: look for new versions, and install them where [canInstall]. */
    val automatic: Boolean = true,
    /** A press of a button installs the new version; otherwise the user gets its page. */
    val canInstall: Boolean = true,
    val phase: UpdatePhase = UpdatePhase.IDLE,
    /** Percent of the download so far. */
    val progress: Int? = null,
    /** Last successful check, milliseconds since the epoch. */
    val checkedMs: Long? = null,
    val problem: UpdateProblem? = null,
    /** The servers must be updated before [available], or the tunnel will not come up again. */
    val serversFirst: Boolean = false,
    /** After an installation the app opens again; on Android the user opens it. */
    val reopens: Boolean = true,
) {
    /** Nothing is going on, so the buttons work. */
    val isIdle: Boolean get() = phase == UpdatePhase.IDLE

    /** One or two sentences about the state, for the settings. */
    fun describe(): String = activity() ?: when {
        available != null -> Strings.updateAvailable(available)
        checkedMs != null -> Strings.UPDATE_LATEST
        else -> Strings.UPDATE_NOT_CHECKED
    }

    /** What is going on or went wrong; null when there is nothing of the kind. */
    fun activity(): String? = when (phase) {
        UpdatePhase.IDLE -> problem?.let(Strings::updateProblem)
        UpdatePhase.CHECKING -> Strings.UPDATE_CHECKING
        UpdatePhase.DOWNLOADING -> Strings.updateDownloading(progress ?: 0)
        UpdatePhase.INSTALLING -> if (reopens) Strings.UPDATE_INSTALLING else Strings.UPDATE_INSTALLING_ANDROID
        UpdatePhase.FINISHING -> Strings.UPDATE_FINISHING
    }

    /** What the user should know before getting the new version. */
    fun hint(tunnelActive: Boolean): String = when {
        serversFirst -> Strings.UPDATE_HINT_SERVERS
        !canInstall -> Strings.UPDATE_HINT_PAGE
        reopens -> if (tunnelActive) Strings.UPDATE_HINT_TUNNEL else Strings.UPDATE_HINT
        else -> if (tunnelActive) Strings.UPDATE_HINT_TUNNEL_ANDROID else Strings.UPDATE_HINT_ANDROID
    }

    /** What the switch for [automatic] means as it stands. */
    fun automaticHint(): String = when {
        !automatic -> Strings.UPDATE_OFF_HINT
        !canInstall -> Strings.UPDATE_NOTIFY_HINT
        reopens -> Strings.UPDATE_AUTO_HINT
        else -> Strings.UPDATE_AUTO_HINT_ANDROID
    }
}

/**
 * Finds new versions of the app and installs them where the platform can. The
 * calls only start the work; [info] says how it goes on.
 */
interface Updater {
    /** What is known; null while there is nobody to ask, and then the screens say nothing. */
    val info: StateFlow<UpdateInfo?>

    /** Looks for a new version now. */
    suspend fun check()

    /** Installs the new version now. */
    suspend fun install()

    /** Turns the checks and installations that nobody asked for on or off. */
    suspend fun setAutomatic(on: Boolean)

    /** Opens the web page where the new version can be downloaded. */
    suspend fun openPage()
}
