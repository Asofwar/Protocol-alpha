package io.github.asofwar.protocolalpha.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.Size
import android.util.TypedValue
import android.view.Gravity
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.lifecycle.awaitInstance
import androidx.camera.view.PreviewView
import io.github.asofwar.protocolalpha.R
import io.github.asofwar.protocolalpha.tunnel.api.QrCodes
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * The camera scanner behind [AndroidPlatformServices.scanQrCode] (ROADMAP
 * T-20.3c): a full-screen preview of CameraX, every frame decoded by ZXing
 * ([QrCodes.decode]) on a background thread until a QR code is found.
 *
 * The text found goes to [AndroidPlatformServices.onQrScanned] in the
 * process, never through an Intent extra: it is a profile with its private
 * key, and extras end up in the system's activity records. The window is
 * closed to screenshots and the recent-apps preview for the same reason,
 * since the preview shows the code itself.
 *
 * Asks for the camera when it starts; a refusal closes the scanner with a
 * message, and a refusal for good opens the app's settings, as Android shows
 * no dialog then.
 */
class QrScanActivity : ComponentActivity() {
    private val app: AlphaApplication
        get() = application as AlphaApplication

    private val cameraPermission: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            onCameraPermissionResult(granted)
        }

    private val scope = MainScope()
    private val found = AtomicBoolean(false)
    private lateinit var analysis: ExecutorService
    private lateinit var preview: PreviewView

    // shouldShowRequestPermissionRationale just before the camera request.
    private var rationaleBefore = false

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        analysis = Executors.newSingleThreadExecutor()
        setContentView(layout())
        if (!app.platform.qrScanPending) {
            // A new process after the old one was killed: nobody waits for the code.
            finish()
            return
        }
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            startCamera()
        } else if (savedInstanceState == null) {
            rationaleBefore = shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)
            cameraPermission.launch(Manifest.permission.CAMERA)
        } else {
            // A recreation (rotation): the request of the previous instance is
            // still on screen, and its result comes to this instance's launcher.
            rationaleBefore = savedInstanceState.getBoolean(RATIONALE_BEFORE)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(RATIONALE_BEFORE, rationaleBefore)
    }

    override fun onDestroy() {
        scope.cancel()
        // CameraX unbinds the use cases when the lifecycle reaches DESTROYED,
        // before this; a frame still being decoded finishes and finds the
        // activity destroyed.
        analysis.shutdown()
        if (isFinishing) app.platform.onQrScanClosed()
        super.onDestroy()
    }

    /** The preview, filling the window, with a hint above the navigation bar. */
    private fun layout(): FrameLayout {
        preview = PreviewView(this)
        // A TextureView draws into this window, which FLAG_SECURE covers for sure.
        preview.implementationMode = PreviewView.ImplementationMode.COMPATIBLE
        preview.scaleType = PreviewView.ScaleType.FILL_CENTER
        val padding = dp(HINT_PADDING_DP)
        val hint = TextView(this)
        hint.setText(R.string.qr_scan_hint)
        hint.setTextColor(Color.WHITE)
        hint.setBackgroundColor(HINT_BACKGROUND)
        hint.gravity = Gravity.CENTER
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, HINT_TEXT_SP)
        hint.setPadding(padding, padding, padding, padding)
        val root = FrameLayout(this)
        root.setBackgroundColor(Color.BLACK)
        root.addView(preview, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        root.addView(
            hint,
            FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM),
        )
        // Edge to edge: the hint keeps clear of the bars and the cutout.
        root.setOnApplyWindowInsetsListener { _, insets ->
            val bars = SystemBars.of(insets)
            hint.setPadding(padding + bars.left, padding, padding + bars.right, padding + bars.bottom)
            insets
        }
        return root
    }

    private fun onCameraPermissionResult(granted: Boolean) {
        if (granted) {
            startCamera()
            return
        }
        Toast.makeText(this, R.string.qr_camera_denied, Toast.LENGTH_LONG).show()
        val rationaleAfter = shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)
        if (WifiAccessPolicy.openAppSettingsAfterRefusal(rationaleBefore, rationaleAfter)) {
            val settings = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null))
            try {
                startActivity(settings)
            } catch (e: RuntimeException) {
                // ActivityNotFoundException or SecurityException: the message is enough.
            }
        }
        finish()
    }

    private fun startCamera() {
        scope.launch {
            val provider = try {
                ProcessCameraProvider.awaitInstance(this@QrScanActivity)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // InitializationException: no camera service, or it failed.
                fail()
                return@launch
            }
            if (!bind(provider)) fail()
        }
    }

    /**
     * Binds the preview and the frame analysis to this activity's lifecycle:
     * the back camera, or the front one on devices that have only that.
     */
    private fun bind(provider: ProcessCameraProvider): Boolean {
        val shown = Preview.Builder().build()
        shown.setSurfaceProvider(preview.surfaceProvider)
        // A profile with ML-KEM keys is a QR code of version 35 to 40, 157 to
        // 177 modules wide; ZXing needs about 3 pixels a module, so the
        // default 640 × 480 frames are too coarse unless the code fills them.
        val resolution = ResolutionSelector.Builder()
            .setResolutionStrategy(
                ResolutionStrategy(ANALYSIS_SIZE, ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER),
            )
            .build()
        val frames = ImageAnalysis.Builder()
            .setResolutionSelector(resolution)
            // Decoding takes longer than a frame; only the newest one is worth it.
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .build()
        frames.setAnalyzer(analysis) { image -> analyze(image) }
        for (camera in listOf(CameraSelector.DEFAULT_BACK_CAMERA, CameraSelector.DEFAULT_FRONT_CAMERA)) {
            try {
                provider.unbindAll()
                provider.bindToLifecycle(this, camera, shown, frames)
                return true
            } catch (e: IllegalArgumentException) {
                // No such camera, or it cannot run both use cases: try the next one.
            } catch (e: IllegalStateException) {
                // The lifecycle is already destroyed, or the camera is in use.
                return false
            }
        }
        return false
    }

    /** On the analysis thread: decodes the frame's Y plane, which is all a QR code needs. */
    private fun analyze(image: ImageProxy) {
        try {
            if (found.get()) return
            val plane = image.planes.firstOrNull() ?: return
            val luma = QrCodes.luma(plane.buffer, image.width, image.height, plane.rowStride, plane.pixelStride) ?: return
            val text = try {
                QrCodes.decode(luma, image.width, image.height)
            } finally {
                // The frame may show a profile.
                luma.fill(0)
            }
            if (text != null && found.compareAndSet(false, true)) runOnUiThread { deliver(text) }
        } finally {
            image.close()
        }
    }

    private fun deliver(text: String) {
        if (isDestroyed) return
        app.platform.onQrScanned(text)
        finish()
    }

    private fun fail() {
        if (isDestroyed) return
        Toast.makeText(this, R.string.qr_camera_failed, Toast.LENGTH_LONG).show()
        finish()
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics).toInt()

    /** Insets of the system bars and the display cutout, in pixels. */
    private class SystemBars(val left: Int, val right: Int, val bottom: Int) {
        companion object {
            fun of(insets: WindowInsets): SystemBars {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                    return SystemBars(bars.left, bars.right, bars.bottom)
                }
                @Suppress("DEPRECATION")
                return SystemBars(insets.systemWindowInsetLeft, insets.systemWindowInsetRight, insets.systemWindowInsetBottom)
            }
        }
    }

    private companion object {
        const val RATIONALE_BEFORE = "rationaleBefore"

        /** Frames for the decoder: Full HD, or the closest the camera offers. */
        val ANALYSIS_SIZE = Size(1920, 1080)

        const val HINT_PADDING_DP = 16
        const val HINT_TEXT_SP = 16f

        /** Black at 60 %, so the hint reads over any picture. */
        val HINT_BACKGROUND: Int = Color.argb(0x99, 0, 0, 0)
    }
}
