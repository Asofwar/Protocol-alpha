package io.github.asofwar.protocolalpha.desktop

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.IOException
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The client over a real Unix socket in a temporary directory, as on Linux and macOS. */
class UnixSocketTest {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val dir: Path = Files.createTempDirectory("alpha-sock")
    private val socket: Path = dir.resolve("control.sock")

    @AfterTest
    fun tearDown() {
        scope.cancel()
        dir.toFile().deleteRecursively()
    }

    /** A listening service; [close] returns once the socket no longer accepts. */
    private class Listener(private val server: ServerSocketChannel, private val acceptor: Thread) {
        fun close() {
            server.close()
            // The JDK closes a socket for real only once the blocked accept returned.
            acceptor.join(5_000)
        }
    }

    /** A service that answers `hello` and echoes every other method's name. */
    private fun listen(): Listener {
        Files.deleteIfExists(socket)
        val server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)
        server.bind(UnixDomainSocketAddress.of(socket))
        val acceptor = thread(isDaemon = true) {
            try {
                while (true) {
                    val client = server.accept()
                    thread(isDaemon = true) { serve(client) }
                }
            } catch (e: IOException) {
                // Closed.
            }
        }
        return Listener(server, acceptor)
    }

    private fun serve(client: SocketChannel) {
        val link = ChannelLink(client)
        val reader = LineReader(link)
        try {
            while (true) {
                val len = reader.nextLine() ?: break
                val request = Json.parseToJsonElement(String(reader.buf, 0, len)).jsonObject
                reader.consume()
                val id = request["id"]!!.jsonPrimitive.content
                val method = request["method"]!!.jsonPrimitive.content
                val result = if (method == "hello") "{\"protocol\":1,\"version\":\"0.1.0\"}" else "{\"method\":\"$method\"}"
                val line = "{\"id\":$id,\"result\":$result}\n".encodeToByteArray()
                link.write(line, 0, line.size)
            }
        } catch (e: IOException) {
            // The client left.
        } finally {
            link.close()
        }
    }

    @Test
    fun connectsCallsAndReconnects() = runBlocking {
        var server = listen()
        val connection = ServiceConnection(UnixSocketConnector(socket), scope, backoff = Backoff(10, 40))
        withTimeout(5_000) { connection.status.first { it is ServiceStatus.Connected } }
        assertEquals("ping", connection.call("ping").use { it.result!!.stringOrNull("method") })
        assertEquals("pong", connection.callBlocking("pong").use { it.result!!.stringOrNull("method") })

        // The service stops (its socket file stays behind for a moment) and comes back.
        server.close()
        connection.close()
        val again = ServiceConnection(UnixSocketConnector(socket), scope, backoff = Backoff(10, 40))
        assertEquals(
            ServiceStatus.Unavailable(Unavailability.NOT_RUNNING),
            withTimeout(5_000) { again.status.first { it is ServiceStatus.Unavailable } },
            "a socket file nobody listens on",
        )
        server = listen()
        withTimeout(5_000) { again.status.first { it is ServiceStatus.Connected } }
        assertEquals("ping", again.call("ping").use { it.result!!.stringOrNull("method") })
        server.close()
    }

    @Test
    fun missingSocketMeansNotRunningOrNotInstalled() {
        val installed = assertFailsWith<ServiceUnavailableException> { UnixSocketConnector(socket) { true }.connect() }
        assertEquals(Unavailability.NOT_RUNNING, installed.reason)
        val missing = assertFailsWith<ServiceUnavailableException> { UnixSocketConnector(socket) { false }.connect() }
        assertEquals(Unavailability.NOT_INSTALLED, missing.reason)
    }

    @Test
    fun negativeAPlainFileIsNoService() {
        Files.writeString(socket, "not a socket")
        val e = assertFailsWith<ServiceUnavailableException> { UnixSocketConnector(socket).connect() }
        assertTrue(e.reason == Unavailability.NOT_RUNNING || e.reason == Unavailability.FAILED, e.reason.name)
    }

    @Test
    fun linkReadEndsWhenClosed() {
        val server = listen()
        val link = UnixSocketConnector(socket).connect()
        val got = AtomicInteger(Int.MIN_VALUE)
        val reader = thread { got.set(link.read(ByteArray(16), 0, 16)) }
        Thread.sleep(50)
        link.close()
        reader.join(5_000)
        assertEquals(-1, got.get(), "a blocked read ends with the end of the stream")
        server.close()
    }

    @Test
    fun pipeOwnerRule() {
        assertTrue(PipeOwner.isTrusted("S-1-5-18"))
        assertTrue(PipeOwner.isTrusted("S-1-5-32-544"))
        for (sid in listOf("S-1-5-21-1111-2222-3333-1001", "S-1-1-0", "S-1-5-32-545", "", "S-1-5-18 ")) {
            assertTrue(!PipeOwner.isTrusted(sid), sid)
        }
    }

    @Test
    fun pipeWritesFailWithoutProgress() {
        assertEquals(10, PipeWrites.advance(0, 10, 10))
        assertEquals(7, PipeWrites.advance(3, 10, 4))
        for ((done, written) in listOf(0 to 0, 3 to -1, 3 to 8)) {
            assertFailsWith<IOException> { PipeWrites.advance(done, 10, written) }
        }
    }

    @Test
    fun connectorPerOs() {
        assertTrue(ServiceClient.connectorForThisOs("Windows 11") is WindowsPipeConnector)
        assertTrue(ServiceClient.connectorForThisOs("Mac OS X") is UnixSocketConnector)
        assertTrue(ServiceClient.connectorForThisOs("Linux") is UnixSocketConnector)
    }
}
