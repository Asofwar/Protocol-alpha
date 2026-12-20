package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.ui.WifiAccess

/**
 * When Android shows Wi-Fi names to the app. Since Android 10 an app needs
 * precise location (ACCESS_FINE_LOCATION) and location turned on in the quick
 * settings; without either, every name reads as `<unknown ssid>`.
 *
 * Auto-tunneling reads names while the app is in the background, from its
 * service. That location use counts as "background" (the service's type is
 * not `location`), so Android 10+ also wants ACCESS_BACKGROUND_LOCATION,
 * "Allow all the time". Android 11+ grants it only on a request of its own,
 * after precise location, and shows its settings page for it instead of a
 * dialog. Before Android 10 the foreground permission covers both.
 */
internal object WifiAccessPolicy {
    /** What [step] asks the platform to do next. */
    enum class Step {
        /** Ask for precise location. */
        REQUEST_PERMISSION,

        /** Ask for location in the background ("Allow all the time"). */
        REQUEST_BACKGROUND_PERMISSION,

        /** Open the system location settings: the permissions are there, location is off. */
        OPEN_LOCATION_SETTINGS,

        /** Nothing is missing, or nothing can help. */
        NOTHING,
    }

    /**
     * The state the auto-tunneling screen shows. [backgroundLocation] is true
     * before Android 10, where no separate permission exists.
     */
    fun state(hasWifi: Boolean, preciseLocation: Boolean, backgroundLocation: Boolean, locationOn: Boolean): WifiAccess =
        when {
            !hasWifi -> WifiAccess.UNSUPPORTED
            !preciseLocation || !backgroundLocation || !locationOn -> WifiAccess.NEEDS_PERMISSION
            else -> WifiAccess.GRANTED
        }

    /**
     * What to do when the user taps "allow" on that screen: one step per tap,
     * so the background request comes on its own, as Android requires.
     */
    fun step(hasWifi: Boolean, preciseLocation: Boolean, backgroundLocation: Boolean, locationOn: Boolean): Step = when {
        !hasWifi -> Step.NOTHING
        !preciseLocation -> Step.REQUEST_PERMISSION
        !backgroundLocation -> Step.REQUEST_BACKGROUND_PERMISSION
        !locationOn -> Step.OPEN_LOCATION_SETTINGS
        else -> Step.NOTHING
    }

    /**
     * After a refused request: true when Android showed no dialog at all, so
     * only the app's system settings can still grant the permission. That is
     * the case when no rationale was due before the request and none is due
     * after it; a first refusal makes Android ask for a rationale, and a
     * second one shows the dialog before it stops asking.
     */
    fun openAppSettingsAfterRefusal(rationaleBefore: Boolean, rationaleAfter: Boolean): Boolean =
        !rationaleBefore && !rationaleAfter
}
