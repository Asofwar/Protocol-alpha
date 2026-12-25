package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.FileTunnelStore
import io.github.asofwar.protocolalpha.ui.JsonSettingsStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.awt.Frame
import java.nio.file.Path

/**
 * The objects behind the window, wired as the Android app wires its own
 * (`AlphaApplication`): the shared [AppController] on top of the service.
 *
 * The tunnel list lives in the service's store, so the controller is built
 * only once the service answered: a store opened without it would look empty,
 * and the next save would overwrite the real list.
 */
class DesktopApp(
    private val client: ServiceClient,
    /** The controller's work: the UI thread, as the screens that share its state. */
    private val uiScope: CoroutineScope,
    /** Background work: the listeners to the service and the backend's polls. */
    private val ioScope: CoroutineScope,
    configDir: Path = ConfigDir.forThisOs(),
) {
    /** The main window, parent of the file dialogs; set by the window itself. */
    @Volatile
    var window: Frame? = null

    private val codec = ServiceProfileCodec(client.data)
    private val updater = ServiceUpdater(client.control, client.data, ioScope)
    private val autoTunnel = ServiceAutoTunnel(client.control, codec, ioScope)
    private val platform = DesktopPlatformServices(client, updater, autoTunnel, ioScope) { window }
    /** The profile shown as a QR code, if any, and the way to close it. */
    val qrCode: StateFlow<QrCode?> = platform.qrCode

    fun closeQrCode() = platform.closeQrCode()

    private val backend = ServiceTunnelBackend(client.control, client.data, codec, ioScope)
    private val settings = runCatching { JsonSettingsStore(LocalBlobStorage(configDir)) }
        // An unreadable settings directory must not stop the app; settings then
        // last until it closes.
        .getOrElse { JsonSettingsStore(null) }
    private val controllerState = MutableStateFlow<AppController?>(null)
    private val building = Mutex()

    /** The controller, once the service answered for the first time. */
    val controller: StateFlow<AppController?> = controllerState.asStateFlow()

    /** Returns once the app has to close, because a new version is about to replace its files. */
    suspend fun awaitInstallation() = updater.awaitInstallation()

    /** Builds the controller if it is not there yet; quietly waits for the next try when the service is gone. */
    suspend fun ensureController() {
        building.withLock {
            if (controllerState.value != null) return
            val storage = ServiceBlobStorage(client.data)
            val store = try {
                withContext(Dispatchers.IO) { FileTunnelStore(storage, PassThroughSecretCipher, codec) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // The service went away while the list was read; the next
                // connection tries again.
                return
            }
            controllerState.value = AppController(uiScope, store, backend, codec, settings, platform)
            ioScope.launch { autoTunnel.follow(settings, store, storage.changes) }
        }
    }
}
