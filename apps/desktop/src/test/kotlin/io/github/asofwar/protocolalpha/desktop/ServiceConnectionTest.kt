package io.github.asofwar.protocolalpha.desktop

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceConnectionTest {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @AfterTest
    fun tearDown() {
        scope.cancel()
    }

    private fun connection(fake: Connector, subscribe: Boolean = false, timeout: Long = 5_000) =
        ServiceConnection(fake, scope, subscribe, Backoff(first = 10, max = 40), callTimeoutMillis = timeout)

    private fun ServiceConnection.awaitStatus(want: (ServiceStatus) -> Boolean): ServiceStatus = runBlocking {
        withTimeout(5_000) { status.first(want) }
    }

    private fun ServiceConnection.awaitConnected() = awaitStatus { it is ServiceStatus.Connected }

    @Test
    fun answersOutOfOrderReachTheirCalls() = runBlocking {
        val held = AtomicReference<Seen?>(null)
        val fake = FakeService(handler = { seen ->
            val first = held.get()
            if (first == null) {
                held.set(seen)
                Reply.Silent
            } else {
                // The second answer goes out first, then the held one.
                Reply.Raw(
                    ("{\"id\":${seen.id},\"result\":{\"n\":2}}\n" +
                        "{\"id\":${first.id},\"result\":{\"n\":1}}\n").encodeToByteArray(),
                )
            }
        })
        val connection = connection(fake)
        assertEquals(ServiceStatus.Connected("0.1.0"), connection.awaitConnected())
        val first = async(Dispatchers.IO) { connection.call("echo") }
        eventually { held.get() != null }
        val second = async(Dispatchers.IO) { connection.call("echo") }
        assertEquals("2", second.await().use { it.result!!["n"]!!.jsonPrimitive.content })
        assertEquals("1", first.await().use { it.result!!["n"]!!.jsonPrimitive.content })
    }

    @Test
    fun pipelinedCallsAreMatchedById() = runBlocking {
        val fake = FakeService(handler = { seen -> Reply.Ok(seen.params!!) })
        val connection = connection(fake)
        connection.awaitConnected()
        val calls = (1..20).map { n -> async(Dispatchers.IO) { connection.call("echo", mapOf("n" to JsonPrimitive(n))) } }
        calls.forEachIndexed { i, call ->
            assertEquals((i + 1).toString(), call.await().use { it.result!!["n"]!!.jsonPrimitive.content })
        }
    }

    @Test
    fun errorsBecomeServiceCallExceptions() = runBlocking {
        val connection = connection(FakeService())
        connection.awaitConnected()
        val e = assertFailsWith<ServiceCallException> { connection.call("format_disk") }
        assertEquals("unknown method", e.message)
        val blocking = assertFailsWith<ServiceCallException> { connection.callBlocking("format_disk") }
        assertEquals("unknown method", blocking.message)
    }

    @Test
    fun secretsTravelAsBase64BothWays() = runBlocking {
        val key = ByteArray(32) { 7 }
        val fake = FakeService(handler = { seen ->
            Reply.Ok(buildJsonObject { put("data_b64", b64(seen.params.secret("private_key_b64")!!.reversedArray())) })
        })
        val connection = connection(fake)
        connection.awaitConnected()
        connection.call("x", secrets = mapOf("private_key_b64" to key)).use { answer ->
            assertContentEquals(key.reversedArray(), answer.takeSecret("data_b64"))
        }
        assertContentEquals(ByteArray(32) { 7 }, key, "the caller's key is left alone")
        val written = fake.clientLinks.single().written
        assertTrue(written.size >= 2)
        assertTrue(written.all { line -> line.all { it == 0.toByte() } }, "every request line was wiped")
    }

    @Test
    fun subscribeDeliversTheCurrentStateAndEvents() = runBlocking {
        val fake = FakeService()
        fake.state = buildJsonObject {
            put("state", "up")
            put("name", "home")
            put("transport", "udp")
        }
        val connection = connection(fake, subscribe = true)
        connection.awaitConnected()
        assertEquals("up", withTimeout(5_000) { connection.events.first() }.stringOrNull("state"))
        fake.pushState(buildJsonObject { put("state", "down") })
        assertEquals("down", withTimeout(5_000) { connection.events.first { it.stringOrNull("state") == "down" } }.stringOrNull("state"))
        assertTrue(fake.seen.any { it.method == "subscribe" })
    }

    @Test
    fun subscriptionSnapshotPrecedesEventsEvenWhenTheHandshakeResumesLate() = runBlocking {
        val fake = FakeService()
        val state = buildJsonObject { put("state", "up") }
        val update = buildJsonObject { put("available", "0.2.0") }
        val auto = buildJsonObject { put("enabled", true) }
        val resume = CountDownLatch(1)
        val connector = Connector {
            val link = fake.connect()
            object : Link by link {
                override fun write(buf: ByteArray, off: Int, len: Int) {
                    val request = Json.parseToJsonElement(String(buf, off, len, Charsets.UTF_8)).jsonObject
                    if (request.stringOrNull("method") != "subscribe") return link.write(buf, off, len)
                    val lines = """
                        {"id":${request["id"]},"result":{"state":{"state":"down"}}}
                        {"event":"state","state":$state}
                        {"event":"update","update":$update}
                        {"event":"auto","auto":$auto}
                    """.trimIndent()
                    fake.pushRaw("$lines\n".encodeToByteArray())
                    // Keep the caller in send() until the reader has routed all four lines.
                    resume.await(5, TimeUnit.SECONDS)
                }
            }
        }
        val connection = connection(connector, subscribe = true)
        try {
            withTimeout(5_000) { connection.auto.first { it == auto } }
        } finally {
            resume.countDown()
        }
        connection.awaitConnected()
        assertEquals(
            listOf(state, update, auto),
            listOf(connection.events.replayCache.single(), connection.updates.value, connection.auto.value),
        )
    }

    @Test
    fun slowCollectorDoesNotBlockCallsOrLeaveTheLatestStateStale() = runBlocking {
        val fake = FakeService(handler = { Reply.Ok(JsonObject(emptyMap())) })
        val connection = connection(fake, subscribe = true)
        connection.awaitConnected()
        val slow = launch(start = CoroutineStart.UNDISPATCHED) {
            connection.events.collect { awaitCancellation() }
        }
        try {
            // Fill the state buffer while the collector still holds the initial state.
            repeat(80) { fake.pushState(fake.state) }
            fake.state = buildJsonObject { put("state", "up") }
            connection.call("subscribe").close()
            assertEquals(fake.state, connection.events.replayCache.single())

            fake.pushState(buildJsonObject { put("state", "down") })
            connection.call("status").close() // The preceding event has now been read.
            assertEquals(fake.state, connection.events.replayCache.single())
        } finally {
            slow.cancel()
        }
    }

    @Test
    fun statusDoesNotPublishASnapshotOrClearSubscriptionFields() = runBlocking {
        val down = buildJsonObject { put("state", "down") }
        val fake = FakeService(handler = { Reply.Ok(buildJsonObject { put("state", down) }) })
        fake.state = buildJsonObject { put("state", "up") }
        fake.update = buildJsonObject { put("available", "0.2.0") }
        fake.auto = buildJsonObject { put("enabled", true) }
        val connection = connection(fake, subscribe = true)
        connection.awaitConnected()
        connection.call("status").use { assertEquals(down, it.result!!["state"]) }
        assertEquals(fake.state, connection.events.replayCache.single())
        assertEquals(fake.update, connection.updates.value)
        assertEquals(fake.auto, connection.auto.value)
    }

    @Test
    fun reconnectsAfterTheServiceRestarts() = runBlocking {
        val fake = FakeService(handler = { Reply.Ok(JsonObject(emptyMap())) })
        fake.update = buildJsonObject { put("available", "0.2.0") }
        fake.auto = buildJsonObject { put("enabled", true) }
        val connection = connection(fake, subscribe = true)
        connection.awaitConnected()
        assertEquals(fake.update, connection.updates.value)
        assertEquals(fake.auto, connection.auto.value)
        fake.refuse = Unavailability.NOT_RUNNING
        fake.dropAll()
        assertEquals(
            ServiceStatus.Unavailable(Unavailability.NOT_RUNNING),
            connection.awaitStatus { it is ServiceStatus.Unavailable },
        )
        val e = assertFailsWith<ServiceUnavailableException> { connection.call("ping") }
        assertEquals(Unavailability.NOT_RUNNING, e.reason)
        fake.update = null
        fake.auto = null
        fake.refuse = null
        connection.awaitConnected()
        assertNull(connection.updates.value)
        assertNull(connection.auto.value)
        connection.call("ping").close()
        assertEquals(2, fake.seen.count { it.method == "subscribe" }, "subscribed again after the reconnect")
    }

    @Test
    fun pendingCallsFailWhenTheConnectionDrops() = runBlocking {
        val fake = FakeService(handler = { Reply.Silent })
        val connection = connection(fake)
        connection.awaitConnected()
        val call = async(Dispatchers.IO) { runCatching { connection.call("never") } }
        eventually { fake.seen.any { it.method == "never" } }
        fake.dropAll()
        assertTrue(call.await().exceptionOrNull() is ServiceUnavailableException)
    }

    @Test
    fun unavailableReasonsReachTheStatus() {
        for (reason in Unavailability.entries) {
            val fake = FakeService().apply { refuse = reason }
            val connection = connection(fake)
            assertEquals(ServiceStatus.Unavailable(reason), connection.awaitStatus { it is ServiceStatus.Unavailable })
            val e = assertFailsWith<ServiceUnavailableException> { connection.callBlocking("hello") }
            assertEquals(reason, e.reason)
            connection.close()
        }
    }

    @Test
    fun negativeOtherProtocolVersionIsIncompatible() {
        val connection = connection(FakeService(protocol = 2))
        assertEquals(
            ServiceStatus.Unavailable(Unavailability.INCOMPATIBLE),
            connection.awaitStatus { it is ServiceStatus.Unavailable },
        )
    }

    @Test
    fun negativeGarbageLinesAreIgnored() = runBlocking {
        val fake = FakeService(handler = { Reply.Ok(JsonObject(emptyMap())) })
        val connection = connection(fake, subscribe = true)
        connection.awaitConnected()
        fake.pushRaw("garbage\n{\"id\":999999,\"result\":{}}\n{\"event\":\"other\"}\n[]\n\n".encodeToByteArray())
        connection.call("ping").close()
        assertTrue(connection.status.value is ServiceStatus.Connected, "the connection survived")
    }

    @Test
    fun negativeOversizedLineDropsTheConnection() = runBlocking {
        val fake = FakeService(handler = { Reply.Ok(JsonObject(emptyMap())) })
        val connection = connection(fake)
        connection.awaitConnected()
        fake.pushRaw(ByteArray(ServiceProtocol.MAX_LINE + 1) { 'x'.code.toByte() })
        connection.awaitStatus { it is ServiceStatus.Unavailable }
        connection.awaitConnected()
        connection.call("ping").close()
    }

    @Test
    fun negativeMissingAnswerTimesOut() {
        val fake = FakeService(handler = { Reply.Silent })
        val connection = connection(fake, timeout = 200)
        connection.awaitConnected()
        assertFailsWith<IOException> { connection.callBlocking("never") }
        assertFailsWith<IOException> { runBlocking { connection.call("never") } }
        assertTrue(connection.status.value is ServiceStatus.Connected)
    }

    @Test
    fun negativeMalformedAnswerIsAnError() = runBlocking {
        val fake = FakeService(handler = { Reply.Raw("{\"id\":2,\"nothing\":1}\n".encodeToByteArray()) })
        val connection = connection(fake)
        connection.awaitConnected()
        // The fake's hello was id 1, so this call is id 2.
        assertFailsWith<ServiceCallException> { connection.call("odd") }
    }

    @Test
    fun closeStopsReconnecting() {
        val fake = FakeService()
        val connection = connection(fake)
        connection.awaitConnected()
        connection.close()
        Thread.sleep(100)
        val before = fake.seen.count { it.method == "hello" }
        Thread.sleep(200)
        assertEquals(before, fake.seen.count { it.method == "hello" })
        assertFailsWith<ServiceUnavailableException> { connection.callBlocking("hello") }
    }
}
