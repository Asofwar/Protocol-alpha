package io.github.asofwar.protocolalpha.tunnel

/**
 * Which apps use the tunnel: `addAllowedApplication` or
 * `addDisallowedApplication` of `VpnService.Builder`, never both.
 *
 * The app's own package always stays outside the tunnel, so the sockets of
 * the Rust core reach the server directly instead of looping through the
 * TUN device; no `VpnService.protect()` call is needed (ROADMAP.md T-16).
 */
internal sealed interface AppSplit {
    /** Package names to pass to the builder. */
    val apps: List<String>

    /** Only [apps] use the tunnel. */
    data class Only(override val apps: List<String>) : AppSplit

    /** Every app except [apps] uses the tunnel. */
    data class AllExcept(override val apps: List<String>) : AppSplit

    companion object {
        /**
         * The split for a profile's `included_apps` and `excluded_apps`, run by
         * the app [ownPackage]. Throws [IllegalArgumentException] with a message
         * safe to show when the lists cannot be applied.
         */
        fun of(includedApps: List<String>, excludedApps: List<String>, ownPackage: String): AppSplit {
            require(includedApps.isEmpty() || excludedApps.isEmpty()) {
                "interface.included_apps and interface.excluded_apps cannot both be set"
            }
            if (includedApps.isNotEmpty()) {
                // Not listing the own package is what keeps it out of the tunnel.
                val apps = includedApps.filter { it != ownPackage }.distinct()
                require(apps.isNotEmpty()) {
                    "interface.included_apps lists only this app, whose traffic never uses the tunnel"
                }
                return Only(apps)
            }
            return AllExcept((excludedApps + ownPackage).distinct())
        }
    }
}
