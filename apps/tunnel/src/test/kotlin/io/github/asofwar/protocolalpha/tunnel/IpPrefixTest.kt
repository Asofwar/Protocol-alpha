package io.github.asofwar.protocolalpha.tunnel

import java.net.Inet4Address
import java.net.Inet6Address
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class IpPrefixTest {
    private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

    @Test
    fun parsesIpv4Prefixes() {
        val prefix = IpPrefix.parse("10.77.0.2/32", "f")
        assertIs<Inet4Address>(prefix.address)
        assertContentEquals(bytes(10, 77, 0, 2), prefix.address.address)
        assertEquals(32, prefix.length)
        assertEquals(0, IpPrefix.parse("0.0.0.0/0", "f").length)
    }

    @Test
    fun parsesIpv6Prefixes() {
        val prefix = IpPrefix.parse("fd00:77::2/128", "f")
        assertIs<Inet6Address>(prefix.address)
        assertContentEquals(
            bytes(0xfd, 0, 0, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2),
            prefix.address.address,
        )
        assertEquals(128, prefix.length)
        assertContentEquals(ByteArray(16), IpPrefix.parse("::/0", "f").address.address)
    }

    @Test
    fun networkClearsHostBits() {
        assertEquals("10.0.0.0", IpPrefix.parse("10.1.2.3/8", "f").network().hostAddress)
        // /23 cuts through the third byte.
        assertContentEquals(bytes(10, 1, 2, 0), IpPrefix.parse("10.1.3.3/23", "f").network().address)
        assertContentEquals(bytes(10, 1, 2, 0), IpPrefix.parse("10.1.2.3/23", "f").network().address)
        assertContentEquals(bytes(0, 0, 0, 0), IpPrefix.parse("192.0.2.1/0", "f").network().address)
        assertContentEquals(bytes(192, 0, 2, 1), IpPrefix.parse("192.0.2.1/32", "f").network().address)
        assertContentEquals(
            bytes(0xfd, 0, 0, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            IpPrefix.parse("fd00:77::2/64", "f").network().address,
        )
        assertContentEquals(
            bytes(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe),
            IpPrefix.parse("2001:db8::ff/127", "f").network().address,
        )
    }

    @Test
    fun parsesAddressLiterals() {
        assertContentEquals(bytes(1, 1, 1, 1), parseIpAddress("1.1.1.1", "dns").address)
        assertContentEquals(
            bytes(0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11),
            parseIpAddress("2606:4700:4700::1111", "dns").address,
        )
        assertContentEquals(
            bytes(0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8),
            parseIpAddress("1:2:3:4:5:6:7:8", "dns").address,
        )
        assertContentEquals(
            bytes(0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 0),
            parseIpAddress("1:2:3:4:5:6:7::", "dns").address,
        )
        assertContentEquals(
            bytes(0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 33),
            parseIpAddress("64:ff9b::192.0.2.33", "dns").address,
        )
        assertContentEquals(
            bytes(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
            parseIpAddress("FE80::1", "dns").address,
        )
    }

    @Test
    fun rejectsWhatIsNotALiteralWithoutAskingAResolver() {
        // getByName() would resolve these names; the parser must refuse them.
        for (text in listOf("localhost", "example.com", "dead", "")) {
            assertFailsWith<IllegalArgumentException>(text) { parseIpAddress(text, "dns") }
        }
    }

    @Test
    fun rejectsMalformedIpv4() {
        for (text in listOf("1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "1..2.3", "1.2.3.4.", "1.2.3.-4", "1.2.3.4 ")) {
            assertFailsWith<IllegalArgumentException>(text) { parseIpAddress(text, "dns") }
        }
    }

    @Test
    fun rejectsMalformedIpv6() {
        val bad = listOf(
            ":::", "1::2::3", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "12345::",
            "fe80::1%eth0", "[::1]", "1:2:3:4:5:6:7:8::", "::1.2.3.4:5", "g::1", "1.2.3.4::",
            "::256.0.0.1",
        )
        for (text in bad) {
            assertFailsWith<IllegalArgumentException>(text) { parseIpAddress(text, "dns") }
        }
    }

    @Test
    fun rejectsMalformedPrefixes() {
        val bad = listOf(
            "10.0.0.1", "10.0.0.1/", "/24", "10.0.0.1/33", "fd00::/129", "10.0.0.1/-1", "10.0.0.1/0x8",
            "10.0.0.1/24/8", "example.com/24", "10.0.0.1/1000",
        )
        for (text in bad) {
            val error = assertFailsWith<IllegalArgumentException>(text) { IpPrefix.parse(text, "peer.allowed_ips") }
            assertTrue(error.message!!.startsWith("peer.allowed_ips"), text)
        }
    }
}
