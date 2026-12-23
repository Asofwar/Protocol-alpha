package io.github.asofwar.protocolalpha.app

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.URI
import java.security.cert.Certificate
import javax.net.ssl.HttpsURLConnection
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ProfileInvitationTest {
    private val origin = "alpha.example.org"
    private val code = "_-a" + "3".repeat(40)

    @Test
    fun acceptsOnlyTheExactAndroidIntentAndOneDnsName() {
        assertNotNull(ProfileInvitation.parse("protocolalpha://profile/", origin, code))
        for (address in listOf("protocolalpha://profile/?a", "https://profile/", "protocolalpha://other/")) {
            assertNull(ProfileInvitation.parse(address, origin, code))
        }
        for (host in listOf(null, "a", "a.", "-a.test", "a.b-", "a..com", "a.123", "user@alpha.example",
            "host.example:443", "host.example:", "host.example:08443", "host.example:65536", "host.example:99999999999",
            "host.example:8443:1", "host.example:8443/", ":8443", "127.0.0.1:8443", "127.0.0.1", "::1", "a.b\n", "a.test/path", "a.test?x", "a".repeat(64) + ".test")) {
            assertNull(ProfileInvitation.parse("protocolalpha://profile/", host, code))
        }
        for (value in listOf(null, "", code.drop(1), code + "=", " " + code, code.drop(1) + ";")) {
            assertNull(ProfileInvitation.parse("protocolalpha://profile/", origin, value))
        }
    }

    @Test
    fun onlyPostsTheCodeOnceAndNeverInTheAddress() {
        val link = valid()
        assertFalse(link.toString().contains(code))
        val wire = Wire(200, "application/toml", "profile")
        val result = link.receive { url ->
            assertEquals("https://alpha.example.org/claim", url.toString())
            wire
        }
        assertEquals("profile", assertIs<ProfileFile.Result.Text>(result).text)
        assertEquals("https://alpha.example.org", wire.getRequestProperty("Origin"))
        assertEquals("POST", wire.requestMethod)
        assertFalse(wire.instanceFollowRedirects)
        assertFalse(wire.useCaches)
        assertEquals(code, wire.sent.toString("UTF-8"))
        assertTrue(wire.closed)
        assertFails { link.receive { error("already consumed") } }
    }

    @Test
    fun thePanelMayHaveAPortOfItsOwn() {
        val link = assertNotNull(ProfileInvitation.parse("protocolalpha://profile/", "$origin:8443", code))
        assertEquals("$origin:8443", link.domain)
        val wire = Wire(200, "application/toml", "profile")
        link.receive { url ->
            assertEquals("https://alpha.example.org:8443/claim", url.toString())
            wire
        }
        assertEquals("https://alpha.example.org:8443", wire.getRequestProperty("Origin"))
    }

    @Test
    fun acceptsTomlParametersButRejectsLookalikes() {
        val wire = Wire(200, "Application/TOML ; charset=utf-8", "profile")
        assertIs<ProfileFile.Result.Text>(valid().receive { wire })
        assertTrue(wire.closed)
        for (type in listOf("application/tomlx", "text/html; application/toml", "")) {
            val wrong = Wire(200, type, "profile")
            assertFails { valid().receive { wrong } }
            assertTrue(wrong.closed)
        }
    }

    @Test
    fun cannotReplaceTheDestinationDuringConfirmation() {
        val inbox = InvitationInbox()
        val first = valid()
        val second = valid()
        assertTrue(inbox.offer(first))
        assertFalse(inbox.offer(second))
        assertFalse(inbox.take(second))
        assertFails { second.receive { Wire(200) } }
        assertTrue(inbox.take(first))
        assertFalse(inbox.take(first))
        val cancelled = valid()
        assertTrue(inbox.offer(cancelled))
        inbox.dismiss(cancelled)
        assertNull(inbox.pending.value)
        assertFails { cancelled.receive { Wire(200) } }
    }

    @Test
    fun rejectsRedirectReplayHtmlAndOversize() {
        for (wire in listOf(Wire(307), Wire(410), Wire(200, "text/html"))) {
            assertFails { valid().receive { wire } }
            assertTrue(wire.closed)
        }
        assertIs<ProfileFile.Result.TooLarge>(valid().receive { Wire(200, data = "x".repeat(65537)) })
        val cancelled = valid()
        cancelled.clear()
        assertFails { cancelled.receive { Wire(200) } }
    }

    private fun valid() = assertNotNull(ProfileInvitation.parse("protocolalpha://profile/", origin, code))

    private class Wire(
        val status: Int,
        val mime: String = "application/toml",
        val data: String = "",
    ) : HttpsURLConnection(URI("https://alpha.example.org/claim").toURL()) {
        val sent = ByteArrayOutputStream()
        var closed = false
        override fun connect() = Unit
        override fun disconnect() { closed = true }
        override fun usingProxy() = false
        override fun getCipherSuite() = "test"
        override fun getLocalCertificates(): Array<Certificate>? = null
        override fun getServerCertificates(): Array<Certificate> = emptyArray()
        override fun getResponseCode() = status
        override fun getContentType() = mime
        override fun getOutputStream() = sent
        override fun getInputStream() = ByteArrayInputStream(data.toByteArray())
    }
}
