package io.github.asofwar.protocolalpha.tunnel

import java.io.File

/** A version of the app that is newer than the installed one. */
public data class AppUpdate(
    /** `MAJOR.MINOR.PATCH`. */
    val version: String,
    /** Whether it may be installed without asking the user. */
    val automatic: Boolean,
    /** Length of the APK in bytes. */
    val size: Long,
)

/** Why there is no answer about a new version. */
public enum class AppUpdateProblem {
    /** No connection to the server, or it broke. */
    NETWORK,

    /** The server has no word about new versions. */
    MISSING,

    /** What came is not what the developers signed. */
    REFUSED,

    /** The APK could not be written to the storage. */
    DISK,

    /** Something that this class has no name for. */
    OTHER,
}

/** [AppUpdates] failed because of [problem]. */
public class AppUpdateException(public val problem: AppUpdateProblem) : Exception(problem.name)

/** Finds new versions of the app (docs/updates.md). The calls block. */
public interface AppUpdates {
    /** The newest version; null when nothing is newer than this app. */
    public fun newest(): AppUpdate?

    /**
     * Downloads the APK of the newest version to [file] and returns that
     * version; null when nothing is newer. Then, and after an
     * [AppUpdateException], there is no [file].
     */
    public fun download(file: File): AppUpdate?
}

/**
 * [AppUpdates] of the Rust core: it trusts only the key of the developers and
 * compares the APK with the signed SHA-256. Its connections do not go through
 * the tunnel, like all others of this app (AlphaVpnService).
 */
public class NativeAppUpdates : AppUpdates {
    override fun newest(): AppUpdate? = answer { NativeBridge.checkUpdate() }

    override fun download(file: File): AppUpdate? = answer { NativeBridge.downloadUpdate(file.path) }

    private inline fun answer(ask: () -> String): AppUpdate? {
        val json = try {
            ask()
        } catch (e: LinkageError) {
            // A build without the library, for work on the screens.
            throw AppUpdateException(AppUpdateProblem.OTHER)
        } catch (e: RuntimeException) {
            throw AppUpdateException(AppUpdateProblem.OTHER)
        }
        return AppUpdateJson.parse(json)
    }
}

/** The answers of `checkUpdate` and `downloadUpdate` (`crates/alpha-android/src/update.rs`). */
internal object AppUpdateJson {
    /** The update in [text], or null when there is none; throws the problem in it. */
    fun parse(text: String): AppUpdate? {
        try {
            val answer = parseJsonObject(text)
            answer.checkFields(setOf("update", "problem"))
            answer.fieldStringOrNull("problem")?.let { name ->
                throw AppUpdateException(
                    AppUpdateProblem.entries.firstOrNull { it.name.lowercase() == name } ?: AppUpdateProblem.OTHER,
                )
            }
            if (answer.fieldValue("update") == null) return null
            val update = answer.fieldObject("update")
            update.checkFields(setOf("version", "automatic", "size"), "update.")
            return AppUpdate(
                version = update.fieldString("version"),
                automatic = update.fieldValue("automatic") as? Boolean ?: throw JsonShapeException("update.automatic"),
                size = update.fieldLong("size"),
            )
        } catch (e: JsonShapeException) {
            throw AppUpdateException(AppUpdateProblem.OTHER)
        }
    }
}
