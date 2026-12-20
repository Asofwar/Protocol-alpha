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
import io.github.asofwar.protocolalpha.autotunnel.NetworkKind
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * The networks the device is connected to, for auto-tunneling and for the
 * Wi-Fi name on its screen. One `ConnectivityManager` callback per process
 * follows Wi-Fi, mobile and Ethernet networks that carry internet traffic;
 * the request leaves VPNs out (`NET_CAPABILITY_NOT_VPN` is in every default
 * request), so a running tunnel does not hide the network under it.
 *
 * Wi-Fi names stay null without location access (see [WifiAccessPolicy]);
 * call [restart] once access changes, so Android reports them again.
 * Callbacks arrive on a binder thread; [networks] and [wifiName] are safe to
 * read from any thread.
 */
internal class NetworkMonitor(context: Context) {
    private val connectivity: ConnectivityManager? =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)

    // From the application context: a WifiManager of an activity leaks it.
    private val wifiManager: WifiManager? =
        context.applicationContext.getSystemService(WifiManager::class.java)

    private val lock = Any()
    private var callback: ConnectivityManager.NetworkCallback? = null
    private val links = LinkedHashMap<Network, LinkFacts>()
    private val currentNetworks = MutableStateFlow<List<AutoNetwork>>(emptyList())
    private val currentName = MutableStateFlow<String?>(null)

    /** Connected networks in the order of [NetworkFacts.networks]; empty when there is none. */
    val networks: StateFlow<List<AutoNetwork>> = currentNetworks.asStateFlow()

    /** Name of the current Wi-Fi network, or null when unknown or not on Wi-Fi. */
    val wifiName: StateFlow<String?> = currentName.asStateFlow()

    /** Starts following networks; does nothing when already started. */
    fun start() {
        val manager = connectivity ?: return
        synchronized(lock) {
            if (callback != null) return
            val next = newCallback()
            val request = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
                // Not in the defaults: leaves out MMS-only and local-only networks.
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            try {
                manager.registerNetworkCallback(request, next)
                callback = next
            } catch (e: RuntimeException) {
                // Too many callbacks in the process, or a vendor's SecurityException:
                // the networks just stay unknown.
            }
        }
    }

    /** Stops following and forgets the networks. */
    fun stop() {
        synchronized(lock) {
            val old = callback ?: return
            callback = null
            try {
                connectivity?.unregisterNetworkCallback(old)
            } catch (e: IllegalArgumentException) {
                // Already unregistered.
            }
            links.clear()
            publish()
        }
    }

    /** Registers again, so Android reports names it hid before (new permission). */
    fun restart() {
        synchronized(lock) {
            stop()
            start()
        }
    }

    private fun update(network: Network, capabilities: NetworkCapabilities, ssid: String?, bssid: String?) {
        val facts = LinkFacts(
            wifi = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
            cellular = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
            ethernet = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
            vpn = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
            ssid = ssid,
            bssid = bssid,
            validated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            captivePortal = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL),
        )
        synchronized(lock) {
            links[network] = facts
            publish()
        }
    }

    private fun remove(network: Network) {
        synchronized(lock) {
            links.remove(network)
            publish()
        }
    }

    private fun publish() {
        val list = NetworkFacts.networks(links.values)
        currentNetworks.value = list
        currentName.value = list.firstOrNull { it.kind == NetworkKind.WIFI && it.ssid != null }?.ssid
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
            val bssid: String? = info?.bssid
            update(network, networkCapabilities, ssid, bssid)
        }

        override fun onLost(network: Network) {
            remove(network)
        }
    }

    /** Android 8 to 11: the name comes from [WifiManager], which knows one Wi-Fi network. */
    private inner class LegacyCallback : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            if (networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                val info = legacyWifiInfo()
                update(network, networkCapabilities, info?.ssid, info?.bssid)
            } else {
                update(network, networkCapabilities, null, null)
            }
        }

        override fun onLost(network: Network) {
            remove(network)
        }
    }

    // Deprecated on Android 12 in favour of the callback above, which needs 12.
    @Suppress("DEPRECATION")
    private fun legacyWifiInfo(): WifiInfo? = wifiManager?.connectionInfo
}
