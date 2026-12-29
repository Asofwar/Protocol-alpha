package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalException
import io.github.asofwar.protocolalpha.tunnel.api.JournalLevel
import io.github.asofwar.protocolalpha.tunnel.api.JournalPage
import io.github.asofwar.protocolalpha.tunnel.api.Padding
import io.github.asofwar.protocolalpha.tunnel.api.PeerProfile
import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TransportMode
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.tunnel.api.TunnelStats
import io.github.asofwar.protocolalpha.ui.FileTunnelStore
import io.github.asofwar.protocolalpha.ui.WifiAccess
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The key and profile calls in Kotlin, for tests: `profile_build` writes the
 * view and keys as JSON instead of TOML and `profile_parse` reads that back,
 * so profiles survive a round trip as through the real service.
 */
class FakeCodec {
    /** Test-only key material (CLAUDE.md §6.11). */
    val generatedKey = ByteArray(32) { 0x51 }
    val generatedSeed = ByteArray(64) { 0x52 }

    fun handle(seen: Seen): Reply? = when (seen.method) {
        "key_generate" -> Reply.Ok(
            buildJsonObject {
                put("private_key_b64", b64(generatedKey))
                put("public_key", "pub-of-" + b64(generatedKey))
            },
        )
        "key_public" -> {
            val key = seen.params.secret("private_key_b64")!!
            if (key.size != 32) Reply.Err("private key must be 32 bytes") else Reply.Ok(buildJsonObject { put("public_key", "pub-of-" + b64(key)) })
        }
        "pq_key_generate" -> Reply.Ok(
            buildJsonObject {
                put("pq_private_key_b64", b64(generatedSeed))
                put("pq_public_key", "pqpub")
            },
        )
        "pq_key_public" -> Reply.Ok(buildJsonObject { put("pq_public_key", "pqpub-" + seen.params.secret("pq_private_key_b64")!!.size) })
        "profile_build" -> {
            val params = seen.params!!
            val view = params["view"]!!.jsonObject
            if (view["addresses"].toString().contains("bad")) {
                Reply.Err("invalid profile JSON: invalid IP address syntax")
            } else {
                val doc = buildJsonObject {
                    put("view", view)
                    for (k in listOf("private_key_b64", "psk_b64", "pq_private_key_b64")) put(k, params[k] ?: JsonNull)
                }
                Reply.Ok(buildJsonObject { put("profile_b64", b64(doc.toString().encodeToByteArray())) })
            }
        }
        "profile_parse" -> {
            val text = seen.params.secret("profile_b64")!!.decodeToString()
            val doc = runCatching { Json.parseToJsonElement(text).jsonObject }.getOrNull()
            if (doc == null) Reply.Err("invalid profile: expected `[`") else Reply.Ok(doc)
        }
        else -> null
    }
}

class CodecAndBackendTest {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val codec = FakeCodec()
    private val store = FakeStore()

    /** Test-only keys (CLAUDE.md §6.11). */
    private val privateKey = ByteArray(32) { 0x11 }
    private val psk = ByteArray(32) { 0x22 }
    private val pqSeed = ByteArray(64) { 0x33 }

    @AfterTest
    fun tearDown() {
        scope.cancel()
    }

    private fun profile(name: String = "home", addresses: List<String> = listOf("10.77.0.2/32")) = TunnelProfile(
        name = name,
        privateKey = privateKey.copyOf(),
        addresses = addresses,
        dns = listOf("1.1.1.1"),
        mtu = 1380,
        padding = Padding.RANDOM,
        peer = PeerProfile(
            publicKey = "c2VydmVy",
            psk = psk.copyOf(),
            endpoint = "203.0.113.10:51820",
            httpsEndpoint = "vpn.example.com",
            httpsPath = "/p",
            transport = TransportMode.AUTO,
            allowedIps = listOf("0.0.0.0/0"),
            keepalive = 15,
            pqPublicKey = "cHE=",
        ),
        pqPrivateKey = pqSeed.copyOf(),
    )

    private fun fake(extra: (Seen) -> Reply? = { null }) = FakeService(handler = { seen ->
        extra(seen) ?: codec.handle(seen) ?: store.handle(seen) ?: Reply.Err("unknown method")
    })

    private fun connected(fake: FakeService, subscribe: Boolean = false): ServiceConnection {
        val connection = ServiceConnection(fake, scope, subscribe, Backoff(10, 40), callTimeoutMillis = 5_000)
        runBlocking { withTimeout(5_000) { connection.status.first { it is ServiceStatus.Connected } } }
        return connection
    }

    @Test
    fun keysComeFromTheService() {
        val service = fake()
        val codecClient = ServiceProfileCodec(connected(service))
        val pair = codecClient.generateKeyPair()
        assertContentEquals(codec.generatedKey, pair.privateKey)
        assertEquals("pub-of-" + b64(codec.generatedKey), pair.publicKey)
        assertEquals("pub-of-" + b64(privateKey), codecClient.publicKeyOf(privateKey))
        val pq = codecClient.generatePqKeyPair()
        assertContentEquals(codec.generatedSeed, pq.privateKey)
        assertEquals("pqpub-64", codecClient.pqPublicKeyOf(pqSeed))
        val e = assertFailsWith<ProfileError> { codecClient.publicKeyOf(ByteArray(31)) }
        assertEquals("private key must be 32 bytes", e.message)
        val lines = service.clientLinks.flatMap { it.written }
        assertTrue(lines.all { line -> line.all { it == 0.toByte() } }, "every request line with a key was wiped")
    }

    @Test
    fun negativeKeysOfTheWrongLengthAreRefused() {
        val codecClient = ServiceProfileCodec(
            connected(fake { seen ->
                if (seen.method == "key_generate") Reply.Ok(buildJsonObject { put("private_key_b64", b64(ByteArray(31))); put("public_key", "x") }) else null
            }),
        )
        assertFailsWith<ProfileError> { codecClient.generateKeyPair() }
    }

    @Test
    fun profilesRoundTripThroughTheService() {
        val codecClient = ServiceProfileCodec(connected(fake()))
        val original = profile()
        val toml = codecClient.toToml(original)
        val back = codecClient.parseProfile("home", toml)
        assertEquals(original, back)
        assertContentEquals(pqSeed, back.pqPrivateKey)
        assertContentEquals(psk, back.peer.psk)
    }

    @Test
    fun httpsCaSurvivesServiceRoundTrip() {
        val codecClient = ServiceProfileCodec(connected(fake()))
        val original = profile()
        val ca = "dGVzdENB"
        val scoped = original.copy(peer = original.peer.copy(httpsCaDer = ca))
        assertNull(ProfileViewJson.encode(original)["peer"]!!.jsonObject["https_ca_der"])
        assertEquals(ca, ProfileViewJson.encode(scoped)["peer"]!!.jsonObject["https_ca_der"]!!.jsonPrimitive.content)
        assertEquals(ca, codecClient.parseProfile("home", codecClient.toToml(scoped)).peer.httpsCaDer)
    }

    @Test
    fun negativeRejectedProfilesNameTheProblem() {
        val codecClient = ServiceProfileCodec(connected(fake()))
        val e = assertFailsWith<ProfileError> { codecClient.toToml(profile(addresses = listOf("bad"))) }
        assertEquals("invalid profile JSON: invalid IP address syntax", e.message)
        assertFailsWith<ProfileError> { codecClient.parseProfile("x", "[interface") }
        assertFailsWith<ProfileError> { codecClient.parseProfile("x", "x".repeat(ServiceProtocol.MAX_PROFILE_LEN + 1)) }
    }

    @Test
    fun negativeUnexpectedViewsAreRefused() {
        val view = ProfileViewJson.encode(profile())
        val peer = JsonObject(view["peer"]!!.jsonObject + ("https_ca_der" to JsonObject(emptyMap())))
        val badCa = JsonObject(view + ("peer" to peer))
        assertFailsWith<ProfileError> { ProfileViewJson.decode("x", badCa, privateKey, null, null) }
        val odd = JsonObject(view + ("extra" to JsonNull))
        assertFailsWith<ProfileError> { ProfileViewJson.decode("x", odd, ByteArray(32), null, null) }
        val noPeer = JsonObject(view - "peer")
        assertFailsWith<ProfileError> { ProfileViewJson.decode("x", noPeer, ByteArray(32), null, null) }
        val badMtu = JsonObject(view + ("mtu" to kotlinx.serialization.json.JsonPrimitive("1380")))
        assertFailsWith<ProfileError> { ProfileViewJson.decode("x", badMtu, ByteArray(32), null, null) }
    }

    @Test
    fun viewJsonMatchesTheRustFields() {
        val view = ProfileViewJson.encode(profile())
        assertEquals(setOf("addresses", "dns", "mtu", "padding", "included_apps", "excluded_apps", "peer"), view.keys)
        val peer = view["peer"]!!.jsonObject
        assertEquals("random", view["padding"]!!.jsonPrimitive.content)
        assertEquals("auto", peer["transport"]!!.jsonPrimitive.content)
        assertEquals("cHE=", peer["pq_public_key"]!!.jsonPrimitive.content)
        assertTrue(view.keys.none { it.endsWith("_b64") } && peer.keys.none { it.contains("psk") }, "no keys in the view")
        val noPq = ProfileViewJson.encode(profile().copy(peer = profile().peer.copy(pqPublicKey = null)))
        assertNull(noPq["peer"]!!.jsonObject["pq_public_key"], "left out when unset, as on Android")
    }

    @Test
    fun fileTunnelStoreOverTheService() = runBlocking {
        val connection = connected(fake())
        val codecClient = ServiceProfileCodec(connection)
        val tunnels = FileTunnelStore(ServiceBlobStorage(connection), PassThroughSecretCipher, codecClient)
        val entry = tunnels.create(profile())
        assertTrue(store.blobs.keys.containsAll(listOf("tunnels-json", "${entry.id}-profile")))
        // A second app instance sees the same list.
        val again = FileTunnelStore(ServiceBlobStorage(connection), PassThroughSecretCipher, codecClient)
        assertEquals(listOf(entry), again.tunnels.value)
        assertEquals(profile(), again.load(entry.id))
        again.delete(entry.id)
        assertEquals(setOf("tunnels-json"), store.blobs.keys)
    }

    @Test
    fun backendStartsAndStopsThroughTheService() = runBlocking {
        val service = fake { seen ->
            when (seen.method) {
                "up" -> Reply.Ok(JsonObject(emptyMap()))
                "down" -> Reply.Ok(JsonObject(emptyMap()))
                "status" -> Reply.Ok(
                    buildJsonObject {
                        put("state", buildJsonObject { put("state", "down") })
                        put(
                            "stats",
                            buildJsonObject {
                                put("rx_bytes", 10)
                                put("tx_bytes", 20)
                                put("last_handshake_ms", 1500)
                                put("transport", "udp")
                                put("endpoint", "udp://203.0.113.10:51820")
                            },
                        )
                    },
                )
                else -> null
            }
        }
        val control = connected(service, subscribe = true)
        val data = connected(service)
        val backend = ServiceTunnelBackend(control, data, ServiceProfileCodec(data), scope, statsPollMillis = 20)
        backend.start(profile())
        val up = service.seen.last { it.method == "up" }
        assertEquals("home", up.params!!["name"]!!.jsonPrimitive.content)
        val sent = Json.parseToJsonElement(up.params.secret("profile_b64")!!.decodeToString()).jsonObject
        assertEquals(b64(privateKey), sent["private_key_b64"]!!.jsonPrimitive.content, "the built profile went to `up`")

        service.pushState(buildJsonObject { put("state", "connecting"); put("name", "home") })
        service.pushState(buildJsonObject { put("state", "up"); put("name", "home"); put("transport", "https") })
        assertEquals(TunnelState.Up("home", Transport.HTTPS), withTimeout(5_000) { backend.state.first { it is TunnelState.Up } })
        eventually { backend.stats().rxBytes == 10L }
        assertEquals(TunnelStats(10, 20, 1500, Transport.UDP, "udp://203.0.113.10:51820"), backend.stats())

        backend.stop()
        assertEquals(TunnelState.Down, backend.state.value)
        assertTrue(service.seen.any { it.method == "down" })
        val lines = service.clientLinks.flatMap { it.written }
        assertTrue(lines.all { line -> line.all { it == 0.toByte() } }, "the profile sent to `up` was wiped")
    }

    @Test
    fun initialStateCannotOverwriteAnImmediateProfileError() = runBlocking {
        val service = fake()
        val control = connected(service, subscribe = true)
        val data = connected(service)
        val dispatcher = StandardTestDispatcher()
        val observers = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            // Hold dispatched work until the service has already rejected the profile.
            val backend = ServiceTunnelBackend(control, data, ServiceProfileCodec(data), observers)
            backend.start(profile(addresses = listOf("bad")))
            val expected = TunnelState.Error("home", "invalid profile JSON: invalid IP address syntax")
            assertEquals(expected, backend.state.value)
            dispatcher.scheduler.runCurrent()
            assertEquals(expected, backend.state.value)
            assertTrue(service.seen.none { it.method == "up" })
        } finally {
            observers.cancel()
            dispatcher.scheduler.runCurrent()
        }
    }

    @Test
    fun disconnectedControlTakesPriorityOverTheCachedState() = runBlocking {
        val service = fake()
        service.state = buildJsonObject { put("state", "up"); put("name", "home"); put("transport", "udp") }
        val control = connected(service, subscribe = true)
        val data = connected(service)
        service.refuse = Unavailability.NOT_RUNNING
        service.dropAll()
        withTimeout(5_000) { control.status.first { it is ServiceStatus.Unavailable } }

        val dispatcher = StandardTestDispatcher()
        val observers = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val backend = ServiceTunnelBackend(control, data, ServiceProfileCodec(data), observers)
            val expected = TunnelState.Error(null, DesktopStrings.unavailable(Unavailability.NOT_RUNNING))
            assertEquals(expected, backend.state.value)
            dispatcher.scheduler.runCurrent()
            assertEquals(expected, backend.state.value)
        } finally {
            observers.cancel()
            dispatcher.scheduler.runCurrent()
        }
    }

    @Test
    fun negativeBackendFailuresEndInErrorStates() = runBlocking {
        val service = fake { seen ->
            when (seen.method) {
                "up" -> Reply.Err("the running tunnel did not stop in time")
                "down" -> Reply.Err("the running tunnel did not stop in time")
                else -> null
            }
        }
        val control = connected(service, subscribe = true)
        val data = connected(service)
        val backend = ServiceTunnelBackend(control, data, ServiceProfileCodec(data), scope)
        backend.start(profile(addresses = listOf("bad")))
        assertEquals(TunnelState.Error("home", "invalid profile JSON: invalid IP address syntax"), backend.state.value)
        assertTrue(service.seen.none { it.method == "up" }, "a rejected profile never reaches `up`")
        backend.start(profile())
        assertEquals(TunnelState.Error("home", "the running tunnel did not stop in time"), backend.state.value)
        backend.stop()
        assertEquals(TunnelState.Error("home", "the running tunnel did not stop in time"), backend.state.value)

        service.refuse = Unavailability.NOT_RUNNING
        service.dropAll()
        val gone = withTimeout(5_000) { backend.state.first { it is TunnelState.Error && it.name == null } }
        assertEquals(TunnelState.Error(null, DesktopStrings.unavailable(Unavailability.NOT_RUNNING)), gone)
        assertEquals(TunnelStats.EMPTY, backend.stats())
    }

    @Test
    fun theJournalComesFromTheService() = runBlocking {
        val page = Json.parseToJsonElement(
            """{"journal":5,"next":3,"first":1,"more":false,"entries":[{"seq":2,"time_ms":10,"last_ms":20,"count":2,
              "level":"warn","tunnel":"home","event":{"code":"no_answer","transport":"udp","server":"203.0.113.10:51820"}}]}""",
        ).jsonObject
        val service = fake { seen ->
            when (seen.method) {
                "journal" -> Reply.Ok(page)
                "journal_clear" -> Reply.Ok(JsonObject(emptyMap()))
                else -> null
            }
        }
        val data = connected(service)
        val backend = ServiceTunnelBackend(connected(service, subscribe = true), data, ServiceProfileCodec(data), scope)
        val entry = JournalEntry(
            2, 10, 20, 2, JournalLevel.WARN, "home", "no_answer", mapOf("transport" to "udp", "server" to "203.0.113.10:51820"),
        )
        assertEquals(JournalPage(5, 3, 1, false, listOf(entry)), backend.readJournal(7))
        assertEquals("7", service.seen.last { it.method == "journal" }.params!!["after"].toString(), "a number, as the service expects")
        backend.clearJournal()
        assertNull(service.seen.last { it.method == "journal_clear" }.params)
    }

    @Test
    fun negativeAServiceWithoutAJournal() = runBlocking {
        var reply: Reply? = null
        val service = fake { seen -> if (seen.method.startsWith("journal")) reply else null }
        val data = connected(service)
        val backend = ServiceTunnelBackend(connected(service, subscribe = true), data, ServiceProfileCodec(data), scope)
        // A service of an earlier version.
        assertEquals(DesktopStrings.OLD_SERVICE, assertFailsWith<JournalException> { backend.readJournal(0) }.message)
        assertEquals(DesktopStrings.OLD_SERVICE, assertFailsWith<JournalException> { backend.clearJournal() }.message)
        reply = Reply.Ok(JsonObject(emptyMap()))
        assertEquals(DesktopStrings.FAILED, assertFailsWith<JournalException> { backend.readJournal(0) }.message)
        service.refuse = Unavailability.NOT_RUNNING
        service.dropAll()
        withTimeout(5_000) { data.status.first { it is ServiceStatus.Unavailable } }
        val gone = assertFailsWith<JournalException> { backend.readJournal(0) }
        assertEquals(DesktopStrings.unavailable(Unavailability.NOT_RUNNING), gone.message)
    }

    @Test
    fun statesAndStatsFromJson() {
        fun state(vararg pairs: Pair<String, String>) = ServiceTunnelBackend.stateOf(
            buildJsonObject { for ((k, v) in pairs) put(k, v) },
        )
        assertEquals(TunnelState.Down, state("state" to "down"))
        assertEquals(TunnelState.Connecting("a"), state("state" to "connecting", "name" to "a"))
        assertEquals(TunnelState.Up("a", Transport.UDP), state("state" to "up", "name" to "a", "transport" to "udp"))
        val exposed = buildJsonObject {
            put("state", "up")
            put("name", "a")
            put("transport", "udp")
            put("dns_applied", false)
        }
        assertEquals(TunnelState.Up("a", Transport.UDP, dnsApplied = false), ServiceTunnelBackend.stateOf(exposed))
        assertEquals(TunnelState.Error("a", "m"), state("state" to "error", "name" to "a", "message" to "m"))
        assertNull(state("state" to "up", "name" to "a", "transport" to "carrier-pigeon"))
        assertNull(state("state" to "rebooting"))
        assertNull(state("state" to "connecting"))
        assertEquals(TunnelStats.EMPTY, ServiceTunnelBackend.statsOf(null))
        val stats = ServiceTunnelBackend.statsOf(
            buildJsonObject {
                put("rx_bytes", 1)
                put("tx_bytes", "2")
                put("last_handshake_ms", JsonNull)
                put("transport", JsonNull)
            },
        )
        assertEquals(TunnelStats(1, 0, null, null, null), stats, "a string is no number")
    }

    @Test
    fun platformTraitsOfAComputer() = runBlocking {
        val client = ServiceClient(fake(), scope) { Backoff(10, 40) }
        val platform = DesktopPlatformServices(
            client,
            ServiceUpdater(client.control, client.data, scope),
            ServiceAutoTunnel(client, ServiceProfileCodec(client.data), scope),
            scope,
        ) { null }
        val traits = platform.traits
        assertTrue(!traits.isAndroid && !traits.canScanQr && !traits.supportsSplitTunneling && !traits.hasSystemVpnSettings)
        withTimeout(5_000) { client.status.first { it is ServiceStatus.Connected } }
        assertTrue(platform.prepareVpn(), "the service is reachable")
        client.close()
        assertEquals(WifiAccess.UNSUPPORTED, platform.wifiAccess.value)
        assertTrue(platform.listApps().isEmpty())
        assertNull(platform.scanQrCode())
    }
}
