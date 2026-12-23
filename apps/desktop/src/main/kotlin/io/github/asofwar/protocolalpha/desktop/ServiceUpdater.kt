package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.ui.UpdateInfo
import io.github.asofwar.protocolalpha.ui.UpdatePhase
import io.github.asofwar.protocolalpha.ui.UpdateProblem
import io.github.asofwar.protocolalpha.ui.Updater
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.longOrNull
import java.awt.Desktop
import java.net.URI

/**
 * [Updater] over `alpha service` (docs/updates.md): the service looks for new
 * versions and, on Windows, installs them with its own rights. This class
 * mirrors what the service says on [control] and passes the user's wishes on
 * through [data], where they do not wait for a tunnel to start or stop.
 *
 * A service from before the updates says nothing about them; [info] is null then.
 */
class ServiceUpdater(
    control: ServiceConnection,
    private val data: ServiceConnection,
    scope: CoroutineScope,
    /** Opens a web page. */
    private val browse: (URI) -> Unit = ::openInBrowser,
) : Updater {
    override val info: StateFlow<UpdateInfo?> =
        control.updates.map { json -> json?.let { infoOf(it) } }.stateIn(scope, SharingStarted.Eagerly, null)

    override suspend fun check() = data.call("update_check").close()

    override suspend fun install() = data.call("update_install").close()

    override suspend fun setAutomatic(on: Boolean) =
        data.call("update_set_automatic", mapOf("automatic" to JsonPrimitive(on))).close()

    override suspend fun openPage() = withContext(Dispatchers.IO) { browse(pageOf(info.value?.available)) }

    /** Returns once the service waits for the app to close, so that the installer can replace its files. */
    suspend fun awaitInstallation() {
        info.first { it?.phase == UpdatePhase.INSTALLING }
    }

    internal companion object {
        private const val RELEASES = "https://github.com/Asofwar/Protocol-alpha/releases"
        private val VERSION = Regex("""\d{1,3}\.\d{1,3}\.\d{1,3}""")

        /** The page of release [version], or of all releases. */
        fun pageOf(version: String?): URI =
            URI(if (version != null && VERSION.matches(version)) "$RELEASES/tag/v$version" else RELEASES)

        /** Whether version [a] is newer than [b]; false when one of them is not a version. */
        private fun isNewer(a: String, b: String): Boolean {
            if (!VERSION.matches(a) || !VERSION.matches(b)) return false
            val parts = a.split('.').zip(b.split('.')) { x, y -> x.toInt().compareTo(y.toInt()) }
            return (parts.firstOrNull { it != 0 } ?: 0) > 0
        }

        /**
         * `UpdateStatus` of the service (`crates/alpha-cli/src/service/protocol.rs`)
         * for an app of version [app]; null when it is not one.
         */
        fun infoOf(json: JsonObject, app: String = DesktopPlatformServices.APP_VERSION): UpdateInfo? {
            fun long(key: String) = (json[key] as? JsonPrimitive)?.takeUnless { it.isString }?.longOrNull
            val installed = json.stringOrNull("installed") ?: return null
            val canInstall = !json.isFalse("can_install")
            return UpdateInfo(
                installed = installed,
                // Without the installer the service and the app are updated
                // apart, and the service knows only its own version.
                available = json.stringOrNull("available")
                    ?: installed.takeIf { !canInstall && isNewer(installed, app) },
                // A service from before this field says nothing: an ordinary version.
                serversFirst = (json["servers_first"] as? JsonPrimitive)?.booleanOrNull == true,
                automatic = !json.isFalse("automatic"),
                canInstall = canInstall,
                // A newer service may do something that this app does not know.
                phase = json.stringOrNull("phase")?.let { name -> UpdatePhase.entries.firstOrNull { it.code == name } }
                    ?: UpdatePhase.IDLE,
                progress = long("progress")?.coerceIn(0, 100)?.toInt(),
                checkedMs = long("checked_ms"),
                problem = json.stringOrNull("problem")?.let { name ->
                    UpdateProblem.entries.firstOrNull { it.code == name } ?: UpdateProblem.OTHER
                },
            )
        }

        /** The service's name of an enum value, such as `app_open`. */
        private val Enum<*>.code: String get() = name.lowercase()
    }
}

/** Opens [page] in the user's browser. */
private fun openInBrowser(page: URI) {
    val desktop = if (Desktop.isDesktopSupported()) Desktop.getDesktop() else null
    if (desktop != null && desktop.isSupported(Desktop.Action.BROWSE)) {
        desktop.browse(page)
    } else {
        // Linux without the libraries of GNOME, which Java needs for it.
        ProcessBuilder("xdg-open", page.toString())
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()
    }
}
