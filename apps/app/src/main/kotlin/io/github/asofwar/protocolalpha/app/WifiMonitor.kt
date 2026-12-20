package io.github.asofwar.protocolalpha.app

import android.annotation.TargetApi
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import io.github.asofwar.protocolalpha.autotunnel.Network as AutoNetwork
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Name of the Wi-Fi network the device uses, for the auto-tunneling screen.
 * Follows Wi-Fi networks with a `ConnectivityManager` callback; the default
 * request leaves VPNs out, so a running tunnel does not hide the Wi-Fi under
 * it. Names stay null without precise location (see [WifiAccessPolicy]);
 * call [restart] once access changes, so Android reports them again.
 *
 * The auto-tunnel service of a later PR extends this to every network type.
 */
internal class WifiMonitor(context: Context) {
    private val connectivity: ConnectivityManager? =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)

    // From the application context: a WifiManager of an activity leaks it.
    private val wifiManager: WifiManager? =
        context.applicationContext.getSystemService(WifiManager::class.java)

    private val lock = Any()
    private var callback: ConnectivityManager.NetworkCallback? = null
    private val names = LinkedHashMap<Network, String?>()
    private val current = MutableStateFlow<String?>(null)

    /** Name of the current Wi-Fi network, or null when unknown or not on Wi-Fi. */
    val name: StateFlow<String?> = current.asStateFlow()

    /** Starts following Wi-Fi networks; does nothing when already started. */
    fun start() {
        val manager = connectivity ?: return
        synchronized(lock) {
            if (callback != null) return
            val next = newCallback()
            val request = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .build()
            try {
                manager.registerNetworkCallback(request, next)
                callback = next
            } catch (e: RuntimeException) {
                // Too many callbacks in the process, or a vendor's SecurityException:
                // the name just stays unknown.
            }
        }
    }

    /** Stops following and forgets the name. */
    fun stop() {
        synchronized(lock) {
            val old = callback ?: return
            callback = null
            try {
                connectivity?.unregisterNetworkCallback(old)
            } catch (e: IllegalArgumentException) {
                // Already unregistered.
            }
            names.clear()
            current.value = null
        }
    }

    /** Registers again, so Android reports names it hid before (new permission). */
    fun restart() {
        synchronized(lock) {
            stop()
            start()
        }
    }

    private fun update(network: Network, rawName: String?) {
        synchronized(lock) {
            names[network] = AutoNetwork.normalizeSsid(rawName)
            publish()
        }
    }

    private fun remove(network: Network) {
        synchronized(lock) {
            names.remove(network)
            publish()
        }
    }

    private fun publish() {
        current.value = names.values.firstOrNull { it != null }
    }

    private fun newCallback(): ConnectivityManager.NetworkCallback =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) LocationInfoCallback() else LegacyCallback()

    /**
     * Android 12+: the name comes with the network's capabilities, but only
     * with [ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO].
     */
    @TargetApi(Build.VERSION_CODES.S)
    private inner class LocationInfoCallback :
        ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val info = networkCapabilities.transportInfo as? WifiInfo
            val ssid: String? = info?.ssid
            update(network, ssid)
        }

        override fun onLost(network: Network) {
            remove(network)
        }
    }

    /** Android 8 to 11: the name comes from [WifiManager], which knows one Wi-Fi network. */
    private inner class LegacyCallback : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            update(network, legacySsid())
        }

        override fun onLost(network: Network) {
            remove(network)
        }
    }

    // Deprecated on Android 12 in favour of the callback above, which needs 12.
    @Suppress("DEPRECATION")
    private fun legacySsid(): String? {
        val info: WifiInfo? = wifiManager?.connectionInfo
        return info?.ssid
    }
}
