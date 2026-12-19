package io.github.asofwar.protocolalpha.autotunnel

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WifiPatternTest {
    private fun p(raw: String, wildcards: Boolean = true) = assertNotNull(WifiPattern.parse(raw, wildcards))

    @Test
    fun exactNameIsCaseSensitive() {
        val pattern = p("Home", wildcards = false)
        assertTrue(pattern.matches("Home", null))
        assertFalse(pattern.matches("home", null))
        assertFalse(pattern.matches("Home2", null))
        assertFalse(pattern.matches(null, null))
    }

    @Test
    fun withoutWildcardsSpecialCharactersAreLiteral() {
        val star = p("*", wildcards = false)
        assertTrue(star.matches("*", null))
        assertFalse(star.matches("Home", null))
        val bang = p("!Cafe", wildcards = false)
        assertFalse(bang.negated)
        assertTrue(bang.matches("!Cafe", null))
    }

    @Test
    fun starAndQuestionMark() {
        assertTrue(p("Office*").matches("Office", null))
        assertTrue(p("Office*").matches("Office-5G", null))
        assertFalse(p("Office*").matches("MyOffice", null))
        assertTrue(p("*cafe*").matches("best cafe ever", null))
        assertTrue(p("Net?").matches("Net1", null))
        assertFalse(p("Net?").matches("Net", null))
        assertFalse(p("Net?").matches("Net12", null))
        assertTrue(p("a*b*c").matches("aXXbYYc", null))
        assertFalse(p("a*b*c").matches("aXXbYY", null))
        assertTrue(p("**").matches("", null))
        assertTrue(p("*").matches("anything at all", null))
    }

    @Test
    fun backslashEscapes() {
        val pattern = p("""Guest\*""")
        assertFalse(pattern.hasWildcards)
        assertTrue(pattern.matches("Guest*", null))
        assertFalse(pattern.matches("Guest-1", null))
        assertTrue(p("""\!Bang""").matches("!Bang", null))
        assertFalse(p("""\!Bang""").negated)
        assertTrue(p("""a\\b""").matches("""a\b""", null))
        assertTrue(p("""What\?""").matches("What?", null))
    }

    @Test
    fun regexCharactersNeedNoEscape() {
        assertTrue(p("my.net (5G) [x]+").matches("my.net (5G) [x]+", null))
        assertFalse(p("my.net").matches("myXnet", null))
    }

    @Test
    fun negation() {
        val pattern = p("!Cafe*")
        assertTrue(pattern.negated)
        assertTrue(pattern.matches("Cafe Central", null))
        assertNull(WifiPattern.parse("!", wildcards = true))
        assertNull(WifiPattern.parse("", wildcards = true))
    }

    @Test
    fun bssidDetectionAndCase() {
        val exact = p("AA:BB:CC:DD:EE:FF", wildcards = false)
        assertTrue(exact.isBssid)
        assertTrue(exact.matches("whatever", "aa:bb:cc:dd:ee:ff"))
        assertFalse(exact.matches("AA:BB:CC:DD:EE:FF", null))

        val wild = p("aa:bb:cc:*")
        assertTrue(wild.isBssid)
        assertTrue(wild.matches(null, "AA:BB:CC:01:02:03"))
        assertFalse(wild.matches(null, "aa:bb:cd:01:02:03"))

        // One colon is a name, not an address.
        assertFalse(p("ab:cd").isBssid)
        // An escaped character makes it a name.
        assertFalse(p("""aa:bb:\*""").isBssid)
    }

    @Test
    fun longHostileNameDoesNotHang() {
        val name = "a".repeat(10_000)
        val pattern = p("*a*a*a*a*a*a*a*a*b")
        assertFalse(pattern.matches(name, null))
    }

    @Test
    fun listTrustSemantics() {
        fun list(vararg e: String) = WifiPatternList(e.toList(), wildcards = true)
        assertTrue(list("Home").contains("Home", null))
        assertFalse(list("!Cafe").contains("Home", null), "only blacklist entries trust nothing")
        assertFalse(list("!Cafe").contains("Cafe", null))
        assertTrue(list("*", "!Cafe*").contains("Home", null), "star trusts everything else")
        assertFalse(list("*", "!Cafe*").contains("Cafe Central", null))
        assertFalse(list("Home").contains(null, null), "unknown name is not trusted")
    }

    @Test
    fun bestMatchRanks() {
        val list = WifiPatternList(listOf("Office*", "Office-5G*", "Office-5G", "aa:bb:*", "aa:bb:cc:dd:ee:ff"), wildcards = true)
        assertEquals(WifiPatternList.Match(WifiPatternList.Match.EXACT_BSSID, 17), list.bestMatch("Office-5G", "aa:bb:cc:dd:ee:ff"))
        assertEquals(WifiPatternList.Match.EXACT_SSID, list.bestMatch("Office-5G", "11:22:33:44:55:66")?.rank)
        assertEquals(WifiPatternList.Match.WILDCARD_BSSID, list.bestMatch("Office-5G-x", "aa:bb:00:00:00:00")?.rank)
        val wildName = list.bestMatch("Office-5G-x", null)
        assertEquals(WifiPatternList.Match(WifiPatternList.Match.WILDCARD_SSID, "Office-5G*".length), wildName)
    }
}
