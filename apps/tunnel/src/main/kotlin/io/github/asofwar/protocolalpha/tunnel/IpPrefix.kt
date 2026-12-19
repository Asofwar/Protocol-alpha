package io.github.asofwar.protocolalpha.tunnel

import java.net.InetAddress

/**
 * An address with a prefix length, `10.77.0.2/32` or `fd00::/64`, as the
 * profile writes interface addresses and allowed IPs.
 *
 * Parsing never asks a name server: [InetAddress.getByName] would look up
 * anything that is not a valid literal, before the tunnel is even up.
 */
internal class IpPrefix(val address: InetAddress, val length: Int) {
    /**
     * [address] with the host bits cleared, as a route needs it
     * (`VpnService.Builder.addRoute` rejects a route with host bits set).
     */
    fun network(): InetAddress {
        val bytes = address.address
        for (i in bytes.indices) {
            val keep = (length - i * Byte.SIZE_BITS).coerceIn(0, Byte.SIZE_BITS)
            val mask = (0xFF shl (Byte.SIZE_BITS - keep)) and 0xFF
            bytes[i] = (bytes[i].toInt() and mask).toByte()
        }
        return InetAddress.getByAddress(bytes)
    }

    override fun toString(): String = "${address.hostAddress}/$length"

    companion object {
        /** Parses `address/length`; throws [IllegalArgumentException] naming [field]. */
        fun parse(text: String, field: String): IpPrefix {
            val slash = text.indexOf('/')
            require(slash > 0) { "$field is not an address with a prefix length" }
            val address = parseIpAddress(text.substring(0, slash), field)
            val lengthText = text.substring(slash + 1)
            require(lengthText.length in 1..3 && lengthText.all { it in '0'..'9' }) {
                "$field has an invalid prefix length"
            }
            val length = lengthText.toInt()
            val max = address.address.size * Byte.SIZE_BITS
            require(length <= max) { "$field has an invalid prefix length" }
            return IpPrefix(address, length)
        }
    }
}

/**
 * Parses an IPv4 or IPv6 address literal (no zone, no brackets); throws
 * [IllegalArgumentException] naming [field]. No name lookup is made.
 */
internal fun parseIpAddress(text: String, field: String): InetAddress {
    val bytes = (if (':' in text) parseIpv6(text) else parseIpv4(text))
        ?: throw IllegalArgumentException("$field is not an IP address")
    // getByAddress never asks a name server.
    return InetAddress.getByAddress(bytes)
}

/** Dotted quad, each part 0..255 without leading zeros (as Rust's parser). */
private fun parseIpv4(text: String): ByteArray? {
    val parts = text.split('.')
    if (parts.size != 4) return null
    val bytes = ByteArray(4)
    for ((i, part) in parts.withIndex()) {
        if (part.isEmpty() || part.length > 3 || !part.all { it in '0'..'9' }) return null
        if (part.length > 1 && part[0] == '0') return null
        val value = part.toInt()
        if (value > 255) return null
        bytes[i] = value.toByte()
    }
    return bytes
}

/** RFC 4291 text form: up to eight groups, one `::`, an IPv4 tail allowed. */
private fun parseIpv6(text: String): ByteArray? {
    if (text.length > MAX_IPV6_TEXT) return null
    val gap = text.indexOf("::")
    if (gap >= 0 && text.indexOf("::", gap + 1) >= 0) return null
    val head = if (gap >= 0) text.substring(0, gap) else text
    val tail = if (gap >= 0) text.substring(gap + 2) else ""
    // The IPv4 tail can only end the address: in `tail`, or in `head` without `::`.
    val headGroups = ipv6Groups(head, ipv4Allowed = gap < 0) ?: return null
    val tailGroups = ipv6Groups(tail, ipv4Allowed = true) ?: return null
    val given = headGroups.size + tailGroups.size
    val groups = when {
        gap < 0 && given == 8 -> headGroups
        gap >= 0 && given <= 7 -> headGroups + List(8 - given) { 0 } + tailGroups
        else -> return null
    }
    val bytes = ByteArray(16)
    for ((i, group) in groups.withIndex()) {
        bytes[2 * i] = (group shr 8).toByte()
        bytes[2 * i + 1] = group.toByte()
    }
    return bytes
}

/** Longest text form: six groups of four plus a dotted quad. */
private const val MAX_IPV6_TEXT = 45

/** The 16-bit groups of one side of `::`; empty text has none. */
private fun ipv6Groups(text: String, ipv4Allowed: Boolean): List<Int>? {
    if (text.isEmpty()) return emptyList()
    val parts = text.split(':')
    val groups = ArrayList<Int>(parts.size + 1)
    for ((i, part) in parts.withIndex()) {
        if (i == parts.lastIndex && '.' in part) {
            if (!ipv4Allowed) return null
            val v4 = parseIpv4(part) ?: return null
            groups += ((v4[0].toInt() and 0xFF) shl 8) or (v4[1].toInt() and 0xFF)
            groups += ((v4[2].toInt() and 0xFF) shl 8) or (v4[3].toInt() and 0xFF)
        } else {
            if (part.isEmpty() || part.length > 4) return null
            if (!part.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
            groups += part.toInt(16)
        }
    }
    return groups
}
