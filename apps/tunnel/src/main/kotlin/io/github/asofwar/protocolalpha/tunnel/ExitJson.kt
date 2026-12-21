package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.ExitInfo
import java.net.Inet6Address
import java.util.Locale

/** Strict view of the three fields crossing JNI. No Android DNS or HTTP call. */
internal object ExitJson {
    fun check(name: String, ipv6: Boolean, handle: () -> Long, running: () -> String?, query: (Long, Int) -> String?): ExitInfo? {
        val before = handle()
        if (before <= 0 || running() != name) return null
        val json = query(before, if (ipv6) 6 else 4) ?: return null
        if (running() != name || handle() != before) return null
        return parse(json, ipv6)
    }

    fun parse(text: String, ipv6: Boolean): ExitInfo? {
        if (text.length > 256) return null
        return try {
            val result = parseJsonObject(text)
            result.checkFields(setOf("ip", "country", "tcp_ms"))
            val ip = result.fieldString("ip")
            val address = parseIpAddress(ip, "ip")
            if ((address is Inet6Address) != ipv6 || address.isAnyLocalAddress ||
                address.isLoopbackAddress || address.isMulticastAddress
            ) return null
            val code = result.fieldString("country")
            if (code.length != 2 || code.any { it !in 'A'..'Z' }) return null
            val ms = result.fieldLong("tcp_ms")
            if (ms !in 0..10_000L) return null
            val country = Locale.Builder().setRegion(code).build().getDisplayCountry(Locale.forLanguageTag("ru"))
            ExitInfo(ip, country.ifBlank { code }, ms)
        } catch (_: JsonShapeException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}
