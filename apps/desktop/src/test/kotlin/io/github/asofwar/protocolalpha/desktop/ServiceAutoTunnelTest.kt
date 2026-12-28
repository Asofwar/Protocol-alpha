package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.tunnel.api.PeerProfile
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import io.github.asofwar.protocolalpha.ui.AutoTunnelPrefs
import io.github.asofwar.protocolalpha.ui.FileTunnelStore
import io.github.asofwar.protocolalpha.ui.JsonSettingsStore
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceAutoTunnelTest {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val codec = FakeCodec()
    private val store = FakeStore()

    @AfterTest
    fun tearDown() {
        scope.cancel()
    }

    /** `AutoStatus` of the service. */
    private fun status(
        enabled: Boolean,
        held: Boolean = false,
        ssid: String? = null,
        network: String? = if (ssid != null) "wifi" else null,
    ) = buildJsonObject {
        put("enabled", enabled)
        put("held", held)
        put("network", network)
        put("ssid", ssid)
    }

    /** A service that takes the rules, unless [refusal] is set. */
    private inner class Rig(
        first: JsonObject? = status(false),
        prefs: AutoTunnelPrefs = AutoTunnelPrefs(),
        dataBackoff: Long = 10,
    ) {
        @Volatile
        var refusal: String? = null

        val fake = FakeService(handler = { seen ->
            if (seen.method == "auto_set") {
                refusal?.let { Reply.Err(it) } ?: Reply.Ok(
                    buildJsonObject { put("auto", status(seen.params!!["enabled"]!!.jsonPrimitive.boolean)) },
                )
            } else {
                codec.handle(seen) ?: store.handle(seen) ?: Reply.Err("unknown method")
            }
        }).also { it.auto = first }
        // The service client opens control first, then the profile store.
        private val backoffs = ArrayDeque(listOf(Backoff(10, 40), Backoff(dataBackoff, maxOf(40, dataBackoff))))
        val client = ServiceClient(fake, scope, backoffs::removeFirst)
        val settings = JsonSettingsStore(null)
        val tunnels: FileTunnelStore
        val auto = ServiceAutoTunnel(client, ServiceProfileCodec(client.data), scope, settleMillis = 20)

        init {
            runBlocking {
                withTimeout(5_000) { client.status.first { it is ServiceStatus.Connected } }
                settings.update { it.copy(autoTunnel = prefs) }
            }
            val storage = ServiceBlobStorage(client.data)
            tunnels = FileTunnelStore(storage, PassThroughSecretCipher, ServiceProfileCodec(client.data))
            scope.launch { auto.follow(settings, tunnels, storage.changes) }
        }

        val sent: List<JsonObject> get() = fake.seen.filter { it.method == "auto_set" }.map { it.params!! }

        fun prefs(change: (AutoTunnelPrefs) -> AutoTunnelPrefs) =
            runBlocking { settings.update { it.copy(autoTunnel = change(it.autoTunnel)) } }

        fun add(name: String, key: Byte = 0x11): TunnelEntry = runBlocking { tunnels.create(profile(name, key)) }

        fun awaitNotice(want: String?) = runBlocking { withTimeout(5_000) { auto.notice.first { it == want } } }
    }

    /** Test-only keys (CLAUDE.md §6.11). */
    private fun profile(name: String, key: Byte = 0x11) = TunnelProfile(
        name = name,
        privateKey = ByteArray(32) { key },
        addresses = listOf("10.77.0.2/32"),
        peer = PeerProfile(publicKey = "c2VydmVy", endpoint = "203.0.113.10:51820", allowedIps = listOf("0.0.0.0/0")),
    )

    private fun JsonObject.names() = this["tunnels"]!!.jsonArray.map { it.jsonObject["name"]!!.jsonPrimitive.content }

    @Test
    fun theRulesGoToTheServiceWithTheProfilesTheyNeed() {
        val rig = Rig()
        val home = rig.add("home")
        rig.add("spare")
        val work = rig.add("work")
        runBlocking { rig.tunnels.setWifiEntries(work.id, listOf("Office")) }
        Thread.sleep(100)
        assertTrue(rig.sent.isEmpty(), "rules that are off stay here")

        rig.prefs { it.copy(enabled = true, exactWifi = listOf("Дом"), wifiStopDelaySeconds = 5) }
        eventually { rig.sent.isNotEmpty() }
        val sent = rig.sent.last()
        assertEquals(listOf("home", "work"), sent.names())
        assertEquals("""["Дом"]""", sent["exact_wifi"].toString())
        assertEquals("5", sent["wifi_stop_delay_secs"].toString())
        assertEquals("null", sent["default_tunnel"].toString())
        val first = sent["tunnels"]!!.jsonArray[0].jsonObject
        assertEquals(home.id, first["id"]!!.jsonPrimitive.content)
        assertTrue(first.secret("profile_b64")!!.decodeToString().contains(b64(ByteArray(32) { 0x11 })))
        for (link in rig.fake.clientLinks) {
            eventually { link.written.toList().all { line -> line.all { it == 0.toByte() } } }
        }

        // Another key in a profile, with nothing new in the list.
        val before = rig.sent.size
        runBlocking { rig.tunnels.update(home.id, profile("home", 0x44)) }
        eventually { rig.sent.size > before }
        val changed = rig.sent.last()["tunnels"]!!.jsonArray[0].jsonObject.secret("profile_b64")!!.decodeToString()
        assertTrue(changed.contains(b64(ByteArray(32) { 0x44 })))

        // Off: said once, without keys.
        rig.prefs { it.copy(enabled = false) }
        eventually { !rig.sent.last()["enabled"]!!.jsonPrimitive.boolean }
        assertTrue(rig.sent.last().names().isEmpty())
    }

    @Test
    fun anAppWithRulesOffLeavesThoseOfAnotherUser() {
        val rig = Rig(first = status(true))
        rig.add("home")
        rig.awaitNotice(DesktopStrings.AUTO_FOREIGN)

        // Restart only the store connection, identified by a round trip.
        val writes = rig.fake.clientLinks.associateWith { it.written.size }
        rig.client.data.callBlocking("hello").close()
        rig.fake.refuse = Unavailability.NOT_RUNNING
        writes.entries.single { (link, count) -> link.written.size > count }.key.close()
        eventually { rig.client.status.value is ServiceStatus.Unavailable }
        rig.fake.refuse = null
        eventually { rig.client.status.value is ServiceStatus.Connected }
        assertEquals(1, rig.fake.seen.count { it.method == "subscribe" })
        rig.prefs { it.copy(onEthernet = true) }
        Thread.sleep(100)
        assertTrue(rig.sent.isEmpty())
        // Turned on here, they are replaced, and then they can be turned off.
        rig.prefs { it.copy(enabled = true) }
        eventually { rig.sent.size == 1 }
        rig.awaitNotice(null)
        rig.prefs { it.copy(enabled = false) }
        eventually { rig.sent.size == 2 }
        rig.awaitNotice(null)
    }

    @Test
    fun aNewServiceGetsTheRulesAgain() {
        val rig = Rig(prefs = AutoTunnelPrefs(enabled = true))
        eventually { rig.sent.size == 1 }
        rig.fake.pushAuto(status(true, ssid = "Cafe"))
        runBlocking { withTimeout(5_000) { rig.auto.wifiName.first { it == "Cafe" } } }
        Thread.sleep(100)
        assertEquals(1, rig.sent.size, "another network is no reason to send them")
        rig.fake.dropAll()
        eventually { rig.sent.size == 2 }
    }

    @Test
    fun supportComesFromTheSubscriptionAndNotTheCurrentWifiName() {
        val prefs = AutoTunnelPrefs(enabled = true, exactWifi = listOf("Home"))
        val rig = Rig(first = null, prefs = prefs)
        rig.awaitNotice(DesktopStrings.AUTO_UNSUPPORTED)
        assertTrue(rig.sent.isEmpty())

        // The same version number can advertise different capabilities.
        rig.fake.auto = status(false)
        rig.fake.dropAll()
        eventually { rig.client.control.auto.value?.get("enabled") == JsonPrimitive(true) }
        assertEquals("""["Home"]""", rig.sent.single()["exact_wifi"].toString())
        rig.fake.pushAuto(status(true, ssid = "Home"))
        eventually { rig.auto.wifiName.value == "Home" }

        // The service can report Wi-Fi even if Windows withholds the name.
        rig.fake.pushAuto(status(true, network = "wifi"))
        eventually { rig.auto.wifiName.value == null }
        assertTrue(rig.auto.supported.value)
        assertEquals(prefs, rig.settings.settings.value.autoTunnel)
        assertEquals(1, rig.sent.size)

        // A rollback to a service without auto rules must leave the settings intact.
        rig.fake.auto = null
        rig.fake.dropAll()
        rig.awaitNotice(DesktopStrings.AUTO_UNSUPPORTED)
        eventually { !rig.auto.supported.value }
        assertEquals(prefs, rig.settings.settings.value.autoTunnel)
        assertEquals(1, rig.sent.size)
        assertContains(DesktopStrings.AUTO_UNSUPPORTED, "Windows")
        assertContains(DesktopStrings.AUTO_UNSUPPORTED, "Linux")
    }

    @Test
    fun restoredControlWaitsForTheProfileStoreToReconnect() {
        val rig = Rig(dataBackoff = 600)
        rig.add("home")
        rig.prefs { it.copy(enabled = true) }
        eventually { rig.sent.size == 1 }
        rig.fake.dropAll()
        eventually { rig.fake.seen.count { it.method == "subscribe" } == 2 }
        eventually { rig.client.status.value is ServiceStatus.Connected }
        eventually { rig.sent.size == 2 }
        assertEquals(listOf("home"), rig.sent.last().names())
        rig.awaitNotice(null)
    }

    @Test
    fun theNoticeSaysWhatIsWrong() {
        val old = Rig(first = null, prefs = AutoTunnelPrefs(enabled = true))
        old.awaitNotice(DesktopStrings.AUTO_UNSUPPORTED)
        Thread.sleep(100)
        assertTrue(old.sent.isEmpty())
        assertNull(old.auto.wifiName.value)

        val rig = Rig()
        rig.refusal = "the settings could not be saved"
        rig.prefs { it.copy(enabled = true) }
        rig.awaitNotice(DesktopStrings.autoFailed("the settings could not be saved"))
        rig.refusal = null
        rig.prefs { it.copy(onEthernet = true) }
        rig.awaitNotice(null)
        rig.fake.pushAuto(status(true, held = true))
        rig.awaitNotice(DesktopStrings.AUTO_HELD)
        // A line over the limit would cost the connection.
        rig.prefs { it.copy(trustedWifi = listOf("x".repeat(ServiceProtocol.MAX_LINE))) }
        rig.awaitNotice(DesktopStrings.autoFailed(DesktopStrings.AUTO_TOO_LARGE))
    }

    @Test
    fun onlyTunnelsThatTheRulesCanStartAreSent() {
        val a = TunnelEntry("a", "a", "")
        val b = TunnelEntry("b", "b", "")
        val c = TunnelEntry("c", "c", "", wifiEntries = listOf("Office"))
        val all = listOf(a, b, c)
        fun of(prefs: AutoTunnelPrefs) = ServiceAutoTunnel.startable(prefs, all)
        assertEquals(listOf(a, c), of(AutoTunnelPrefs()))
        assertEquals(listOf(b, c), of(AutoTunnelPrefs(defaultTunnel = "b")))
        assertEquals(listOf(a, b, c), of(AutoTunnelPrefs(defaultTunnel = "gone", ethernetTunnel = "b")))
        assertEquals(emptyList(), ServiceAutoTunnel.startable(AutoTunnelPrefs(), emptyList()))
    }

    @Test
    fun objectsInAnArrayBecomeOneLine() {
        val item = objectBytes(mapOf("id" to JsonPrimitive("a")), mapOf("profile_b64" to byteArrayOf(1, 2, 3)))
        val line = requestLine(7, "auto_set", mapOf("enabled" to JsonPrimitive(true)), arrays = mapOf("tunnels" to listOf(item, item)))
        val one = """{"id":"a","profile_b64":"AQID"}"""
        val want = """{"id":7,"method":"auto_set","params":{"enabled":true,"tunnels":[$one,$one]}}""" + "\n"
        assertEquals(want, line.decodeToString())
        assertEquals("{}", objectBytes(emptyMap()).decodeToString())
    }
}
