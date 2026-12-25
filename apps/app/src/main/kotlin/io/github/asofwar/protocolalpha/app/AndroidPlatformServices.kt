package io.github.asofwar.protocolalpha.app

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.database.Cursor
import android.graphics.Bitmap
import android.graphics.Color
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.provider.Settings
import android.widget.Toast
import io.github.asofwar.protocolalpha.BuildConfig
import io.github.asofwar.protocolalpha.R
import io.github.asofwar.protocolalpha.autotunnel.Network
import io.github.asofwar.protocolalpha.tunnel.AndroidTunnelBackend
import io.github.asofwar.protocolalpha.tunnel.NativeAppUpdates
import io.github.asofwar.protocolalpha.tunnel.api.QrCodes
import io.github.asofwar.protocolalpha.ui.AppInfo
import io.github.asofwar.protocolalpha.ui.AppSettings
import io.github.asofwar.protocolalpha.ui.PickedFile
import io.github.asofwar.protocolalpha.ui.PlatformServices
import io.github.asofwar.protocolalpha.ui.PlatformTraits
import io.github.asofwar.protocolalpha.ui.WifiAccess
import io.github.asofwar.protocolalpha.ui.isActive
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * What [AndroidPlatformServices] needs from the activity on screen: launchers
 * of the Activity Result API, registered in `onCreate`. Every `launch` method
 * returns false when the request could not start. Public only because
 * [MainActivity], which Android instantiates, implements it.
 */
interface ActivityHost {
    /** Shows the system dialog that allows this app's VPN. */
    fun launchVpnConsent(intent: Intent): Boolean

    /** Lets the user pick a file to import. */
    fun launchOpenDocument(): Boolean

    /** Lets the user choose where to save a file named [name]. */
    fun launchCreateDocument(name: String): Boolean

    /** Like [launchCreateDocument], for a plain text file. */
    fun launchCreateText(name: String): Boolean

    /** Asks for POST_NOTIFICATIONS (Android 13+). */
    fun launchNotificationPermission(): Boolean

    /** Asks for precise and approximate location, for Wi-Fi names. */
    fun launchLocationPermission(): Boolean

    /** Asks for location in the background (Android 10+), for Wi-Fi names in auto-tunneling. */
    fun launchBackgroundLocationPermission(): Boolean

    /** Whether Android wants a rationale before asking for location ([background] or precise) again. */
    fun shouldShowLocationRationale(background: Boolean): Boolean

    /** Starts [intent] from the activity. */
    fun startActivitySafely(intent: Intent): Boolean

    /**
     * Shows [code], a profile's QR code, titled [title], in a window closed to
     * screenshots; the host erases and recycles the bitmap when it closes.
     * False when nothing was shown, and the bitmap is still the caller's.
     */
    fun showQrCode(title: String, code: Bitmap): Boolean
}

/**
 * [PlatformServices] on Android. Lives as long as the process, like
 * [io.github.asofwar.protocolalpha.ui.AppController]; the activity on screen
 * [attach]es itself as the [ActivityHost] and its launchers hand results back
 * through the `on...Result` methods. A request made while no activity is
 * attached ends at once as cancelled.
 *
 * Suspending calls switch to the threads they need, so they are safe on the
 * main thread; nothing here holds the activity after it is destroyed.
 */
internal class AndroidPlatformServices(
    context: Context,
    private val backend: AndroidTunnelBackend,
    // The app's main-thread scope, for work that outlives a call (asking for the VPN consent).
    private val scope: CoroutineScope,
    updateMemory: UpdateMemory,
    interrupted: InterruptedTunnel,
) : PlatformServices {
    private val context: Context = context.applicationContext

    @Volatile
    private var host: ActivityHost? = null

    private val vpnConsent = ResultRelay(false)
    private val notificationPermission = ResultRelay(false)
    private val openedDocument = ResultRelay<Uri?>(null)
    private val createdDocument = ResultRelay<Uri?>(null)
    private val qrScan = ResultRelay<String?>(null)

    // shouldShowRequestPermissionRationale just before the last location
    // request, and whether that request was for background location.
    @Volatile
    private var locationRationaleBefore = false

    @Volatile
    private var backgroundRequested = false

    private val hasWifi = this.context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI)
    private val monitor = NetworkMonitor(this.context)
    private val access = MutableStateFlow(currentWifiAccess())
    private val toggles = MutableSharedFlow<String?>(extraBufferCapacity = TOGGLE_BUFFER)

    override val traits: PlatformTraits = PlatformTraits(
        isAndroid = true,
        hasMobileData = this.context.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY),
        // QrScanActivity, with the back camera or else the front one.
        canScanQr = this.context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY),
        supportsSplitTunneling = true,
        // NET_CAPABILITY_CAPTIVE_PORTAL and NET_CAPABILITY_VALIDATED.
        reportsCaptivePortal = true,
        // BootReceiver.
        supportsStartOnBoot = true,
        hasSystemVpnSettings = true,
        // A dialog of MainActivity.
        canShowQr = true,
    )

    override val appVersion: String = BuildConfig.VERSION_NAME

    /** Installs new versions; [UpdateReceiver] brings it Android's answers. */
    val installer: ApkInstaller = ApkInstaller(
        this.context,
        show = {
            visibility.awaitVisible()
            openActivity(it)
        },
        onBegin = interrupted::onInstall,
        onLateFailure = { updater.onLateFailure(it) },
    )

    override val updater: AppUpdater = AppUpdater(
        installed = appVersion,
        updates = NativeAppUpdates(),
        installer = installer,
        memory = updateMemory,
        file = File(this.context.cacheDir, "update.apk"),
        browse = { openActivity(Intent(Intent.ACTION_VIEW, Uri.parse(RELEASES_URL))) },
        onAutomatic = { UpdateJob.sync(this.context, it) },
    )

    /** Whether an activity of the app is on the screen. */
    val visibility = Visibility { scope.launch { updater.onVisible() } }

    override val wifiAccess: StateFlow<WifiAccess> = access.asStateFlow()

    override val currentWifiName: StateFlow<String?> = monitor.wifiName

    /** Connected networks, for auto-tunneling. */
    val networks: StateFlow<List<Network>> = monitor.networks

    /**
     * Manual toggles ([onManualToggle]) for the auto-tunnel service while it
     * runs: the id of the tunnel started by hand, or null after a stop.
     */
    val manualToggles: SharedFlow<String?> = toggles.asSharedFlow()

    /** Returns once the auto-tunnel service listens to [manualToggles], or after [timeoutMs]. */
    suspend fun awaitAutoTunnel(timeoutMs: Long) {
        withTimeoutOrNull(timeoutMs) { toggles.subscriptionCount.first { it > 0 } }
    }

    init {
        monitor.start()
    }

    // Activity

    /** [activity] is on screen; called from its `onCreate`. */
    fun attach(activity: ActivityHost) {
        host = activity
    }

    /**
     * [activity] is destroyed. When it is [finishing] for good and no other
     * activity took over, open requests end as cancelled; on a recreation
     * (rotation) they stay open for the new activity's launchers.
     */
    fun detach(activity: ActivityHost, finishing: Boolean) {
        if (host === activity) host = null
        if (finishing && host == null) {
            vpnConsent.cancel()
            notificationPermission.cancel()
            openedDocument.cancel()
            createdDocument.cancel()
            qrScan.cancel()
        }
    }

    /** Result of [ActivityHost.launchVpnConsent]. */
    fun onVpnConsentResult() {
        // The result code is not trusted: only Android's own answer counts.
        vpnConsent.deliver(backend.consentIntent() == null)
    }

    /** Result of [ActivityHost.launchOpenDocument]. */
    fun onDocumentOpened(uri: Uri?) {
        openedDocument.deliver(uri)
    }

    /** Result of [ActivityHost.launchCreateDocument] and [ActivityHost.launchCreateText]. */
    fun onDocumentCreated(uri: Uri?) {
        createdDocument.deliver(uri)
    }

    /** Whether [scanQrCode] waits for [QrScanActivity]. */
    val qrScanPending: Boolean
        get() = qrScan.isPending

    /** [QrScanActivity] found [text]; it is a profile, so it never leaves the process. */
    fun onQrScanned(text: String) {
        qrScan.deliver(text)
    }

    /** [QrScanActivity] closed; a scan still waiting ends with nothing. */
    fun onQrScanClosed() {
        qrScan.cancel()
    }

    /** Result of [ActivityHost.launchNotificationPermission]. */
    fun onNotificationPermissionResult(granted: Boolean) {
        notificationPermission.deliver(granted)
    }

    /**
     * Result of [ActivityHost.launchLocationPermission] and
     * [ActivityHost.launchBackgroundLocationPermission].
     */
    fun onLocationPermissionResult() {
        refreshAccess()
        val current = host ?: return
        val background = backgroundRequested
        val granted = if (background) backgroundLocation() else preciseLocation()
        if (!granted &&
            WifiAccessPolicy.openAppSettingsAfterRefusal(locationRationaleBefore, current.shouldShowLocationRationale(background))
        ) {
            current.startActivitySafely(appDetailsIntent())
        }
    }

    /**
     * Rereads permissions and location; the activity calls it on resume, since
     * the user may have changed them in the system settings.
     */
    fun refreshAccess() {
        val next = currentWifiAccess()
        if (access.value == next) return
        access.value = next
        // Android reports names it hid before only to a new registration.
        monitor.restart()
    }

    // PlatformServices

    override fun nowMillis(): Long = System.currentTimeMillis()

    override suspend fun prepareVpn(): Boolean = withContext(Dispatchers.Main.immediate) {
        val intent = backend.consentIntent()
        val allowed = intent == null || vpnConsent.await { host?.launchVpnConsent(intent) ?: false }
        if (allowed) askForNotifications()
        allowed
    }

    /**
     * Android 13+: before a tunnel starts, asks for the status notification
     * if it is not allowed yet; it shows that the VPN runs and lets the user
     * stop it. The tunnel starts either way, and after two refusals Android
     * answers without showing the dialog.
     */
    private suspend fun askForNotifications() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val granted = context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        if (granted) return
        notificationPermission.await { host?.launchNotificationPermission() ?: false }
    }

    override suspend fun pickProfileFile(): PickedFile? {
        val uri = withContext(Dispatchers.Main.immediate) {
            openedDocument.await { host?.launchOpenDocument() ?: false }
        } ?: return null
        val name = withContext(Dispatchers.IO) { displayName(uri) } ?: ProfileFile.DEFAULT_NAME
        val result = withContext(Dispatchers.IO) { readProfile(uri) }
        val problem = when (result) {
            is ProfileFile.Result.Text -> return PickedFile(name, result.text)
            ProfileFile.Result.TooLarge -> R.string.import_too_large
            ProfileFile.Result.NotText -> R.string.import_not_text
            null -> R.string.import_unreadable
        }
        toast(problem)
        return null
    }

    private fun readProfile(uri: Uri): ProfileFile.Result? = try {
        val input: InputStream? = context.contentResolver.openInputStream(uri)
        input?.use { ProfileFile.read(it) }
    } catch (e: IOException) {
        null
    } catch (e: RuntimeException) {
        // SecurityException, or a provider's IllegalArgumentException.
        null
    }

    private fun displayName(uri: Uri): String? = try {
        val cursor: Cursor? = context.contentResolver.query(
            uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null,
        )
        cursor?.use { if (it.moveToFirst() && !it.isNull(0)) it.getString(0) else null }
    } catch (e: RuntimeException) {
        null
    }

    override suspend fun scanQrCode(): String? = withContext(Dispatchers.Main.immediate) {
        val scanner = Intent(context, QrScanActivity::class.java)
        qrScan.await { host?.startActivitySafely(scanner) ?: false }
    }

    override suspend fun showQrCode(title: String, text: String): Boolean {
        val code = withContext(Dispatchers.Default) { qrBitmap(text) } ?: return false
        // Set where the host takes the bitmap, so that a cancellation right
        // after cannot erase a bitmap on screen.
        var handedOver = false
        try {
            withContext(Dispatchers.Main.immediate) { handedOver = host?.showQrCode(title, code) ?: false }
        } finally {
            if (!handedOver) {
                code.eraseColor(Color.WHITE)
                code.recycle()
            }
        }
        // No activity to show it on is not a reason to save a file instead.
        return true
    }

    /**
     * The QR code of [text], one pixel per module, or null when the text does
     * not fit in one. Mutable, so that the host can erase it.
     */
    private fun qrBitmap(text: String): Bitmap? {
        val matrix = QrCodes.encode(text) ?: return null
        val pixels = QrCodes.pixels(matrix)
        try {
            val code = Bitmap.createBitmap(matrix.width, matrix.height, Bitmap.Config.ARGB_8888)
            code.setPixels(pixels, 0, matrix.width, 0, 0, matrix.width, matrix.height)
            return code
        } finally {
            pixels.fill(0)
            matrix.clear()
        }
    }

    override fun readClipboardText(): String? {
        val clipboard: ClipboardManager? = context.getSystemService(ClipboardManager::class.java)
        val clip: ClipData? = clipboard?.primaryClip
        if (clip == null || clip.itemCount == 0) return null
        val item: ClipData.Item? = clip.getItemAt(0)
        val text: CharSequence? = item?.coerceToText(context)
        return text?.toString()
    }

    override fun copyToClipboard(text: String, sensitive: Boolean): Boolean {
        val clipboard: ClipboardManager? = context.getSystemService(ClipboardManager::class.java)
        if (clipboard == null) return false
        val clip = ClipData.newPlainText(context.getString(R.string.app_name), text)
        if (sensitive) {
            // Hides the text from the clipboard preview and from keyboards' suggestions.
            val extras = PersistableBundle()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            } else {
                extras.putBoolean(LEGACY_EXTRA_IS_SENSITIVE, true)
            }
            clip.description.setExtras(extras)
        }
        clipboard.setPrimaryClip(clip)
        return true
    }

    override suspend fun saveProfileFile(suggestedName: String, text: String): Boolean =
        saveFile(text) { it.launchCreateDocument(suggestedName) }

    override suspend fun saveJournalFile(suggestedName: String, text: String): Boolean =
        saveFile(text) { it.launchCreateText(suggestedName) }

    private suspend fun saveFile(text: String, pickPlace: (ActivityHost) -> Boolean): Boolean {
        val uri = withContext(Dispatchers.Main.immediate) {
            createdDocument.await { host?.let(pickPlace) ?: false }
        } ?: return false
        val written = withContext(Dispatchers.IO) { writeDocument(uri, text) }
        if (!written) toast(R.string.export_failed)
        return written
    }

    private fun writeDocument(uri: Uri, text: String): Boolean {
        val bytes = text.encodeToByteArray()
        try {
            val output: OutputStream? = context.contentResolver.openOutputStream(uri, "wt")
            if (output == null) return false
            output.use { it.write(bytes) }
            return true
        } catch (e: IOException) {
            deleteDocument(uri)
            return false
        } catch (e: RuntimeException) {
            deleteDocument(uri)
            return false
        } finally {
            // A profile holds the private key.
            bytes.fill(0)
        }
    }

    // A half-written file is of no use; the provider may refuse, then it stays.
    private fun deleteDocument(uri: Uri) {
        try {
            DocumentsContract.deleteDocument(context.contentResolver, uri)
        } catch (e: IOException) {
            // Nothing more to do.
        } catch (e: RuntimeException) {
            // Nothing more to do.
        }
    }

    override fun openSystemVpnSettings() {
        if (!openActivity(Intent(Settings.ACTION_VPN_SETTINGS))) {
            showToast(R.string.vpn_settings_missing)
        }
    }

    override suspend fun listApps(): List<AppInfo> = withContext(Dispatchers.IO) {
        InstalledApps.load(context)
    }

    override fun requestWifiAccess() {
        when (WifiAccessPolicy.step(hasWifi, preciseLocation(), backgroundLocation(), locationOn())) {
            WifiAccessPolicy.Step.REQUEST_PERMISSION -> {
                val current = host ?: return
                backgroundRequested = false
                locationRationaleBefore = current.shouldShowLocationRationale(background = false)
                if (!current.launchLocationPermission()) current.startActivitySafely(appDetailsIntent())
            }
            WifiAccessPolicy.Step.REQUEST_BACKGROUND_PERMISSION -> {
                val current = host ?: return
                backgroundRequested = true
                locationRationaleBefore = current.shouldShowLocationRationale(background = true)
                if (!current.launchBackgroundLocationPermission()) current.startActivitySafely(appDetailsIntent())
            }
            WifiAccessPolicy.Step.OPEN_LOCATION_SETTINGS -> {
                openActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS))
            }
            WifiAccessPolicy.Step.NOTHING -> refreshAccess()
        }
    }

    override fun onManualToggle(tunnelId: String?) {
        // Without a running auto-tunnel service nobody listens, and the toggle
        // has nothing to hold off.
        toggles.tryEmit(tunnelId)
    }

    /**
     * Starts or stops the auto-tunnel service. It reads the rules itself;
     * start on boot needs nothing here ([BootReceiver] reads the setting).
     * When auto-tunneling is on but the VPN is not allowed yet, asks for it
     * as a manual start does: the service can start no tunnel without it.
     */
    override fun onSettingsChanged(settings: AppSettings) {
        val enabled = settings.autoTunnel.enabled
        if (AutoTunnelService.sync(context, enabled)) return
        scope.launch {
            if (prepareVpn() && AutoTunnelService.sync(context, enabled)) return@launch
            showToast(R.string.auto_tunnel_needs_vpn)
        }
    }

    /** The work of [UpdateJob]; returns the version to tell the user about. */
    suspend fun updateInBackground(): String? = updater.runInBackground {
        Surroundings(
            tunnelActive = backend.state.value.isActive,
            appVisible = visibility.isVisible,
            metered = context.getSystemService(ConnectivityManager::class.java)?.isActiveNetworkMetered != false,
        )
    }

    // Helpers

    private fun currentWifiAccess(): WifiAccess =
        WifiAccessPolicy.state(hasWifi, preciseLocation(), backgroundLocation(), locationOn())

    private fun preciseLocation(): Boolean =
        context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

    // Before Android 10 the foreground permission covers the background as well.
    private fun backgroundLocation(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
            context.checkSelfPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION) == PackageManager.PERMISSION_GRANTED

    private fun locationOn(): Boolean {
        val manager: LocationManager? = context.getSystemService(LocationManager::class.java)
        if (manager == null) return true
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            manager.isLocationEnabled
        } else {
            manager.isProviderEnabled(LocationManager.GPS_PROVIDER) ||
                manager.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
        }
    }

    private fun appDetailsIntent(): Intent =
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null))

    /** Starts [intent] from the activity, or as a new task without one. */
    private fun openActivity(intent: Intent): Boolean {
        host?.let { return it.startActivitySafely(intent) }
        return try {
            context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            true
        } catch (e: ActivityNotFoundException) {
            false
        } catch (e: SecurityException) {
            false
        }
    }

    /** Shows the string resource [text]; call it on the main thread. */
    private fun showToast(text: Int) {
        Toast.makeText(context, text, Toast.LENGTH_LONG).show()
    }

    /** [showToast] from any thread. */
    private suspend fun toast(text: Int) {
        withContext(Dispatchers.Main.immediate) { showToast(text) }
    }

    private companion object {
        const val RELEASES_URL = "https://github.com/Asofwar/Protocol-alpha/releases"

        // ClipDescription.EXTRA_IS_SENSITIVE before Android 13, which some keyboards read.
        const val LEGACY_EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"

        // Toggles come from taps; more than a few between two engine steps is impossible.
        const val TOGGLE_BUFFER = 16
    }
}
