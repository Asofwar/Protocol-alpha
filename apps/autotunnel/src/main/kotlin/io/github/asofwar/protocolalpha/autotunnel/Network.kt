package io.github.asofwar.protocolalpha.autotunnel

/** Type of a network the device is connected to. */
enum class NetworkKind {
    /** Wired network. Wins over every other type. */
    ETHERNET,

    /** Wi-Fi. Wins over mobile data. */
    WIFI,

    /** Mobile data (Android only). */
    MOBILE,
}

/**
 * One connected network as the platform reports it.
 *
 * The platform layer fills this in from the OS (ConnectivityManager on Android,
 * the OS network APIs on desktop). The engine never asks the OS itself.
 */
data class Network(
    /** Network type. */
    val kind: NetworkKind,
    /** Wi-Fi name, or null when unknown (for example without location permission). */
    val ssid: String? = null,
    /** Access point address in `aa:bb:cc:dd:ee:ff` form, or null when unknown. */
    val bssid: String? = null,
    /** The OS confirmed that this network reaches the internet. */
    val validated: Boolean = true,
    /** The network shows a sign-in page (captive portal) that is not passed yet. */
    val captivePortal: Boolean = false,
) {
    /** Helpers for platform layers. */
    companion object {
        /**
         * Cleans a Wi-Fi name as Android reports it: strips the surrounding quotes
         * and maps the placeholder for an unknown name to null.
         */
        fun normalizeSsid(raw: String?): String? {
            if (raw == null) return null
            val unquoted = if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
                raw.substring(1, raw.length - 1)
            } else {
                raw
            }
            return unquoted.takeUnless { it.isEmpty() || it == UNKNOWN_SSID }
        }

        /** Cleans an access point address; Android reports `02:00:00:00:00:00` when hidden. */
        fun normalizeBssid(raw: String?): String? =
            raw?.lowercase()?.takeUnless { it.isEmpty() || it == HIDDEN_BSSID }

        private const val UNKNOWN_SSID = "<unknown ssid>"
        private const val HIDDEN_BSSID = "02:00:00:00:00:00"
    }
}

/**
 * Picks the network whose rules apply when several are connected: Ethernet, then
 * Wi-Fi, then mobile data.
 *
 * With [treatUnusableWifiAsMobile], a Wi-Fi network that the OS did not validate
 * is skipped while mobile data is connected, because the OS then sends traffic over
 * mobile data and mobile rules should apply.
 */
fun activeNetwork(networks: List<Network>, treatUnusableWifiAsMobile: Boolean): Network? {
    networks.firstOrNull { it.kind == NetworkKind.ETHERNET }?.let { return it }
    val mobile = networks.firstOrNull { it.kind == NetworkKind.MOBILE }
    val wifi = networks.firstOrNull { it.kind == NetworkKind.WIFI }
    if (wifi != null && !(treatUnusableWifiAsMobile && !wifi.validated && mobile != null)) return wifi
    return mobile
}
