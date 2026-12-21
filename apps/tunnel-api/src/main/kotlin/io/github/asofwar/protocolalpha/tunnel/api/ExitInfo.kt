package io.github.asofwar.protocolalpha.tunnel.api

/** One manual check. No profile, credential or full trace is included. */
public data class ExitInfo(
    /** Public IP address seen through this tunnel. */
    val ip: String,
    /** Country estimated from the IP, in the language of the app. */
    val country: String,
    /** Time to establish the TCP connection, without TLS and HTTP. */
    val tcpMs: Long,
)

/** Optional on platforms that can measure through an active tunnel. */
public fun interface ExitChecker {
    /** Returns null for a missing route, changed tunnel or failed check. Never switches IP family. */
    public suspend fun checkExit(name: String, ipv6: Boolean): ExitInfo?
}
