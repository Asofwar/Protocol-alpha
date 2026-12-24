package io.github.asofwar.protocolalpha.app

import android.Manifest
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.res.Configuration
import android.content.res.Resources
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.drawable.BitmapDrawable
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.ImageView
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import io.github.asofwar.protocolalpha.R
import io.github.asofwar.protocolalpha.ui.AlphaApp
import io.github.asofwar.protocolalpha.ui.AlphaTheme
import io.github.asofwar.protocolalpha.ui.screens.InvitationDialog
import io.github.asofwar.protocolalpha.ui.ThemeMode

/**
 * The only activity: shows [AlphaApp] edge to edge and serves as the
 * [ActivityHost] of [AndroidPlatformServices] while it exists.
 *
 * The launchers are registered as properties, that is before `onCreate`
 * returns, as the Activity Result API requires; a result that arrives after a
 * recreation goes to the new instance's launcher and from there to the
 * request still waiting in [AndroidPlatformServices].
 */
class MainActivity : ComponentActivity(), ActivityHost {
    private val app: AlphaApplication
        get() = application as AlphaApplication

    private val vpnConsent: ActivityResultLauncher<Intent> =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            app.platform.onVpnConsentResult()
        }

    private val openDocument: ActivityResultLauncher<Array<String>> =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            app.platform.onDocumentOpened(uri)
        }

    private val createDocument: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.CreateDocument(PROFILE_MIME_TYPE)) { uri ->
            app.platform.onDocumentCreated(uri)
        }

    private val createText: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.CreateDocument(TEXT_MIME_TYPE)) { uri ->
            app.platform.onDocumentCreated(uri)
        }

    private val notificationPermission: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            app.platform.onNotificationPermissionResult(granted)
        }

    private val locationPermission: ActivityResultLauncher<Array<String>> =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
            app.platform.onLocationPermissionResult()
        }

    private val backgroundLocationPermission: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {
            app.platform.onLocationPermissionResult()
        }

    // FLAG_SECURE is on while a screen shows keys or the QR code dialog is open.
    private var keysOnScreen = false
    private var qrDialog: AlertDialog? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        val controller = app.controller
        applySystemBars(controller.settings.value.theme)
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) openInvitation(intent)
        app.platform.attach(this)
        setContent {
            val settings by controller.settings.collectAsState()
            val stack by controller.backStack.collectAsState()
            val invitation by app.invitations.pending.collectAsState()
            val secure = showsKeys(stack)
            LaunchedEffect(settings.theme) { applySystemBars(settings.theme) }
            LaunchedEffect(secure) {
                keysOnScreen = secure
                applySecure()
            }
            BackHandler(enabled = canGoBack(stack)) { controller.back() }
            AlphaApp(controller)
            invitation?.let { ticket ->
                AlphaTheme(settings.theme) {
                    InvitationDialog(
                        ticket.domain,
                        onDismiss = { app.invitations.dismiss(ticket) },
                        accept = { app.receiveInvitation(ticket) },
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        openInvitation(intent)
    }

    private fun openInvitation(incoming: Intent) {
        if (incoming.action != Intent.ACTION_VIEW) return
        setIntent(Intent())
        if (incoming.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return
        val ticket = try {
            ProfileInvitation.parse(
                incoming.dataString,
                incoming.getStringExtra("server"),
                incoming.getStringExtra("code"),
            )
        } catch (_: RuntimeException) {
            // A foreign intent can contain a malformed parcel.
            null
        }
        app.offerInvitation(ticket)
    }

    override fun onStart() {
        super.onStart()
        // The list of tunnels says the same.
        UpdateNotice.cancel(this)
    }

    override fun onResume() {
        super.onResume()
        app.platform.refreshAccess()
    }

    override fun onDestroy() {
        // The dialog would leak its window; its dismissal erases the code.
        qrDialog?.dismiss()
        app.platform.detach(this, finishing = isFinishing)
        super.onDestroy()
    }

    private fun applySecure() {
        if (keysOnScreen || qrDialog != null) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    /**
     * Transparent system bars with icons that match the app's theme, which the
     * user may set apart from the system's (Settings, theme).
     */
    private fun applySystemBars(theme: ThemeMode) {
        val dark = { resources: Resources ->
            val night = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
            darkSystemBars(theme, systemDark = night == Configuration.UI_MODE_NIGHT_YES)
        }
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT, dark),
            // The scrims of androidx.activity's default, for 3-button navigation before Android 10.
            navigationBarStyle = SystemBarStyle.auto(LIGHT_SCRIM, DARK_SCRIM, dark),
        )
    }

    // ActivityHost

    override fun launchVpnConsent(intent: Intent): Boolean = launch { vpnConsent.launch(intent) }

    override fun launchOpenDocument(): Boolean = launch { openDocument.launch(arrayOf(ANY_MIME_TYPE)) }

    override fun launchCreateDocument(name: String): Boolean = launch { createDocument.launch(name) }

    override fun launchCreateText(name: String): Boolean = launch { createText.launch(name) }

    override fun launchNotificationPermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        return launch { notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS) }
    }

    override fun launchLocationPermission(): Boolean = launch {
        // Android 12+ shows the precise/approximate choice only when both are asked.
        locationPermission.launch(
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION),
        )
    }

    override fun launchBackgroundLocationPermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
        // Android 11+ shows its settings page with "Allow all the time" instead of a dialog.
        return launch { backgroundLocationPermission.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION) }
    }

    override fun shouldShowLocationRationale(background: Boolean): Boolean = when {
        !background -> shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_FINE_LOCATION)
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q ->
            shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
        else -> false
    }

    override fun startActivitySafely(intent: Intent): Boolean = launch { startActivity(intent) }

    /**
     * The QR code in a dialog: closed to screenshots and screen sharing like
     * the screens with keys, the activity's window too while it is open, for
     * the recent-apps preview; at full brightness for the other camera. The
     * code goes away with the activity (rotation): it is shown again from the
     * tunnel screen.
     */
    override fun showQrCode(title: String, code: Bitmap): Boolean {
        if (isFinishing || isDestroyed) return false
        qrDialog?.dismiss()
        val drawable = BitmapDrawable(resources, code)
        // Sharp modules: scaled pixel by pixel, not smoothed.
        drawable.isFilterBitmap = false
        val image = ImageView(this)
        image.setImageDrawable(drawable)
        image.scaleType = ImageView.ScaleType.FIT_CENTER
        val frame = FrameLayout(this)
        val side = qrSide(code.width)
        frame.addView(image, FrameLayout.LayoutParams(side, side, Gravity.CENTER))
        val dialog = AlertDialog.Builder(this)
            .setTitle(title)
            .setView(frame)
            .setPositiveButton(R.string.qr_close, null)
            .create()
        dialog.window?.let { window ->
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            val attributes = window.attributes
            attributes.screenBrightness = WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_FULL
            window.attributes = attributes
        }
        dialog.setOnDismissListener {
            image.setImageDrawable(null)
            code.eraseColor(Color.WHITE)
            code.recycle()
            if (qrDialog === dialog) {
                qrDialog = null
                applySecure()
            }
        }
        qrDialog = dialog
        applySecure()
        dialog.show()
        return true
    }

    /**
     * Side of the QR code on screen, in pixels: most of the width in portrait,
     * room for the title and the button in landscape, and a whole number of
     * pixels per module of a code [modules] wide.
     */
    private fun qrSide(modules: Int): Int {
        val metrics = resources.displayMetrics
        val room = minOf((metrics.widthPixels * QR_WIDTH_SHARE).toInt(), (metrics.heightPixels * QR_HEIGHT_SHARE).toInt())
        return maxOf(1, room / modules) * modules
    }

    /** Runs [block]; false when no app handles the intent (a device without a file picker). */
    private inline fun launch(block: () -> Unit): Boolean = try {
        block()
        true
    } catch (e: ActivityNotFoundException) {
        false
    } catch (e: SecurityException) {
        false
    }

    private companion object {
        /** Profiles are TOML; providers keep the `.toml` name with this type. */
        const val PROFILE_MIME_TYPE = "application/toml"
        const val TEXT_MIME_TYPE = "text/plain"

        /** Profile files come with any type (`.toml` is unknown to many providers). */
        const val ANY_MIME_TYPE = "*/*"

        val LIGHT_SCRIM: Int = Color.argb(0xe6, 0xFF, 0xFF, 0xFF)
        val DARK_SCRIM: Int = Color.argb(0x80, 0x1b, 0x1b, 0x1b)

        /** Shares of the screen the QR code may take. */
        const val QR_WIDTH_SHARE = 0.85
        const val QR_HEIGHT_SHARE = 0.6
    }
}
