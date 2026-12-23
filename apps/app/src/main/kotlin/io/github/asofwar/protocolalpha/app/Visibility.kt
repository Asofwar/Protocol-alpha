package io.github.asofwar.protocolalpha.app

import android.app.Activity
import android.app.Application
import android.os.Bundle
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first

/**
 * Counts the started activities, so that nothing replaces the app while the
 * user looks at it, and no dialog is opened where Android would drop it.
 */
internal class Visibility(
    /** The app came to the screen. */
    private val onVisible: () -> Unit,
) : Application.ActivityLifecycleCallbacks {
    // Changed on the main thread only.
    private val started = MutableStateFlow(0)

    val isVisible: Boolean get() = started.value > 0

    /** Returns once the app is on the screen. */
    suspend fun awaitVisible() {
        started.first { it > 0 }
    }

    override fun onActivityStarted(activity: Activity) = onStarted()

    override fun onActivityStopped(activity: Activity) = onStopped()

    internal fun onStarted() {
        started.value++
        if (started.value == 1) onVisible()
    }

    internal fun onStopped() {
        started.value--
    }

    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}

    override fun onActivityResumed(activity: Activity) {}

    override fun onActivityPaused(activity: Activity) {}

    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}

    override fun onActivityDestroyed(activity: Activity) {}
}
