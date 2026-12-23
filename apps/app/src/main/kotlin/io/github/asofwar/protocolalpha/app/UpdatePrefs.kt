package io.github.asofwar.protocolalpha.app

import android.content.Context
import android.content.SharedPreferences

/**
 * [UpdateMemory] in a file of its own, and the tunnel that an update of the
 * app interrupts. What it knows about new versions counts only for the
 * [installed] version that found it.
 */
internal class UpdatePrefs(context: Context, installed: String) : UpdateMemory, TunnelMemory {
    private val prefs: SharedPreferences = context.getSharedPreferences("updates", Context.MODE_PRIVATE)

    init {
        if (prefs.getString(INSTALLED, null) != installed) {
            prefs.edit()
                .remove(CHECKED).remove(AVAILABLE).remove(SERVERS_FIRST).remove(FAILED).remove(TOLD).remove(STOPPED)
                .putString(INSTALLED, installed)
                .apply()
        }
    }

    override var automatic: Boolean
        get() = prefs.getBoolean(AUTOMATIC, true)
        set(value) = prefs.edit().putBoolean(AUTOMATIC, value).apply()

    override var checkedMs: Long?
        get() = if (prefs.contains(CHECKED)) prefs.getLong(CHECKED, 0) else null
        set(value) = prefs.edit().run { if (value == null) remove(CHECKED) else putLong(CHECKED, value) }.apply()

    override var available: String? by TextPref(AVAILABLE)

    override var serversFirst: Boolean
        get() = prefs.getBoolean(SERVERS_FIRST, false)
        set(value) = prefs.edit().putBoolean(SERVERS_FIRST, value).apply()

    override var failed: String? by TextPref(FAILED)

    override var told: String? by TextPref(TOLD)

    override var stopped: Int
        get() = prefs.getInt(STOPPED, 0)
        set(value) = prefs.edit().putInt(STOPPED, value).apply()

    override var tunnel: String? by TextPref(TUNNEL)

    private class TextPref(private val key: String) {
        operator fun getValue(owner: UpdatePrefs, property: Any?): String? = owner.prefs.getString(key, null)

        // A null removes the key.
        operator fun setValue(owner: UpdatePrefs, property: Any?, value: String?) =
            owner.prefs.edit().putString(key, value).apply()
    }

    private companion object {
        const val INSTALLED = "installed"
        const val AUTOMATIC = "automatic"
        const val CHECKED = "checked"
        const val AVAILABLE = "available"
        const val SERVERS_FIRST = "servers_first"
        const val FAILED = "failed"
        const val TOLD = "told"
        const val STOPPED = "stopped"
        const val TUNNEL = "tunnel"
    }
}
