package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.ui.AppInfo
import io.github.asofwar.protocolalpha.ui.AppSettings
import io.github.asofwar.protocolalpha.ui.PickedFile
import io.github.asofwar.protocolalpha.ui.PlatformServices
import io.github.asofwar.protocolalpha.ui.PlatformTraits
import io.github.asofwar.protocolalpha.ui.Updater
import io.github.asofwar.protocolalpha.ui.WifiAccess
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.awt.FileDialog
import java.awt.Frame
import java.awt.Toolkit
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.Properties

/**
 * [PlatformServices] of a computer: AWT file dialogs and clipboard, and the
 * service of `alpha` instead of an OS VPN permission. Auto-tunneling by Wi-Fi,
 * split tunneling, QR codes and a start at login are not there yet, so the
 * screens hide them.
 */
class DesktopPlatformServices(
    private val client: ServiceClient,
    override val updater: Updater,
    /** The app's window, the parent of its dialogs. */
    private val window: () -> Frame?,
) : PlatformServices {
    override val traits: PlatformTraits = TRAITS

    override val appVersion: String = APP_VERSION

    private val wifiAccessState = MutableStateFlow(WifiAccess.UNSUPPORTED)
    private val wifiName = MutableStateFlow<String?>(null)

    override val wifiAccess: StateFlow<WifiAccess> = wifiAccessState.asStateFlow()

    override val currentWifiName: StateFlow<String?> = wifiName.asStateFlow()

    override fun nowMillis(): Long = System.currentTimeMillis()

    /** No OS permission on a computer: the service runs the tunnel, so it must be reachable. */
    override suspend fun prepareVpn(): Boolean = client.status.value is ServiceStatus.Connected

    override suspend fun pickProfileFile(): PickedFile? {
        val path = withContext(Dispatchers.Main) { chooseFile(FileDialog.LOAD, null) } ?: return null
        return withContext(Dispatchers.IO) { ProfileFiles.read(path) }
    }

    override suspend fun scanQrCode(): String? = null

    override fun readClipboardText(): String? =
        try {
            Toolkit.getDefaultToolkit().systemClipboard.getData(DataFlavor.stringFlavor) as? String
        } catch (e: Exception) {
            // Empty, not text, or held by another program.
            null
        }

    /** Desktop clipboards have no "sensitive" mark; [sensitive] is ignored. */
    override fun copyToClipboard(text: String, sensitive: Boolean) {
        try {
            val selection = StringSelection(text)
            Toolkit.getDefaultToolkit().systemClipboard.setContents(selection, selection)
        } catch (e: IllegalStateException) {
            // The clipboard is busy; nothing to do.
        }
    }

    override suspend fun saveProfileFile(suggestedName: String, text: String): Boolean {
        val path = withContext(Dispatchers.Main) { chooseFile(FileDialog.SAVE, suggestedName) } ?: return false
        return withContext(Dispatchers.IO) {
            try {
                ProfileFiles.write(path, text)
                true
            } catch (e: IOException) {
                false
            }
        }
    }

    override fun openSystemVpnSettings() = Unit

    override suspend fun listApps(): List<AppInfo> = emptyList()

    override fun requestWifiAccess() = Unit

    override fun onManualToggle(tunnelId: String?) = Unit

    override fun onSettingsChanged(settings: AppSettings) = Unit

    /** Shows an AWT file dialog; on the UI thread. */
    private fun chooseFile(mode: Int, suggestedName: String?): Path? {
        val dialog = FileDialog(window(), if (mode == FileDialog.LOAD) "Импорт профиля" else "Экспорт профиля", mode)
        if (suggestedName != null) dialog.file = suggestedName
        dialog.isVisible = true
        val dir = dialog.directory ?: return null
        val file = dialog.file ?: return null
        return Path.of(dir, file)
    }

    /** Facts of this platform. */
    companion object {
        /**
         * Version shown in the About section: the workspace version of
         * Cargo.toml, which the build writes into a resource.
         */
        val APP_VERSION: String =
            checkNotNull(DesktopPlatformServices::class.java.getResourceAsStream("/protocol-alpha.properties"))
                .use { file -> Properties().apply { load(file) } }
                .getProperty("version")

        /** What a computer supports for now. */
        val TRAITS = PlatformTraits(
            isAndroid = false,
            hasMobileData = false,
            canScanQr = false,
            supportsSplitTunneling = false,
            reportsCaptivePortal = false,
            supportsStartOnBoot = false,
            hasSystemVpnSettings = false,
        )
    }
}

/** Reading and writing profile files picked by the user. */
internal object ProfileFiles {
    /** One byte more than any profile the service accepts. */
    private const val MAX_READ = ServiceProtocol.MAX_PROFILE_LEN + 1

    /**
     * Reads [path] as UTF-8 text. A larger file is cut after [MAX_READ] bytes,
     * which is still too large, so the import says so instead of reading it all.
     */
    fun read(path: Path): PickedFile {
        val bytes = Files.newInputStream(path).use { it.readNBytes(MAX_READ) }
        try {
            return PickedFile(path.fileName.toString(), bytes.decodeToString())
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Writes [text] (a profile with its private key) to [path], readable by its
     * owner only where the file system has POSIX modes.
     */
    fun write(path: Path, text: String) {
        val bytes = text.encodeToByteArray()
        try {
            // On POSIX file systems a temporary file starts as rw------- and
            // keeps its mode through the move.
            val temp = Files.createTempFile(path.toAbsolutePath().parent, ".alpha-export", ".tmp")
            try {
                Files.write(temp, bytes, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
                Files.move(temp, path, StandardCopyOption.REPLACE_EXISTING)
            } finally {
                Files.deleteIfExists(temp)
            }
        } finally {
            bytes.fill(0)
        }
    }
}
