package io.github.asofwar.protocolalpha.desktop

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put
import java.io.IOException
import java.util.Base64
import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.thread
import kotlin.concurrent.withLock

/** One direction of an in-memory stream: blocking reads, unbounded writes. */
class BytePipe {
    private val lock = ReentrantLock()
    private val ready = lock.newCondition()
    private var data = ByteArray(0)
    private var closed = false

    fun write(buf: ByteArray, off: Int, len: Int) = lock.withLock {
        if (closed) throw IOException("pipe closed")
        data += buf.copyOfRange(off, off + len)
        ready.signalAll()
    }

    fun read(buf: ByteArray, off: Int, len: Int): Int = lock.withLock {
        while (data.isEmpty() && !closed) ready.await()
        if (data.isEmpty()) return -1
        val n = minOf(len, data.size)
        System.arraycopy(data, 0, buf, off, n)
        data = data.copyOfRange(n, data.size)
        n
    }

    fun close() = lock.withLock {
        closed = true
        ready.signalAll()
    }
}

/**
 * A [Link] over two [BytePipe]s. [written] keeps every buffer passed to
 * [write] as the same array, not a copy, so tests can check it was wiped.
 */
class MemoryLink(private val incoming: BytePipe, private val outgoing: BytePipe) : Link {
    val written: MutableList<ByteArray> = Collections.synchronizedList(ArrayList())

    override fun read(buf: ByteArray, off: Int, len: Int): Int = incoming.read(buf, off, len)

    override fun write(buf: ByteArray, off: Int, len: Int) {
        written += buf
        outgoing.write(buf, off, len)
    }

    override fun close() {
        incoming.close()
        outgoing.close()
    }

    companion object {
        /** Two ends of one connection. */
        fun pair(): Pair<MemoryLink, MemoryLink> {
            val a = BytePipe()
            val b = BytePipe()
            return MemoryLink(a, b) to MemoryLink(b, a)
        }
    }
}

/** What a fake method returns: a result object, or an error text. */
sealed interface Reply {
    data class Ok(val result: JsonObject) : Reply

    data class Err(val message: String) : Reply

    /** Raw bytes sent as they are, for malformed answers. */
    class Raw(val line: ByteArray) : Reply

    /** No answer at all. */
    data object Silent : Reply
}

/** One request as the fake service saw it. */
data class Seen(val method: String, val params: JsonObject?, val id: Long = 0)

/**
 * The control channel of `alpha service` in miniature, for tests: answers
 * `hello` and `subscribe` itself and the rest with [handler]. Each [connect]
 * starts a session on a fresh [MemoryLink] pair, unless [refuse] is set.
 */
class FakeService(
    var protocol: Long = ServiceProtocol.VERSION,
    var handler: (Seen) -> Reply = { Reply.Err("unknown method") },
) : Connector {
    /** Every request of every session, in order. */
    val seen: MutableList<Seen> = CopyOnWriteArrayList()

    /** Client ends of every connection, for checks on what was written. */
    val clientLinks: MutableList<MemoryLink> = CopyOnWriteArrayList()

    /** When set, [connect] fails with it. */
    @Volatile
    var refuse: Unavailability? = null

    /** The state `subscribe` reports. */
    @Volatile
    var state: JsonObject = buildJsonObject { put("state", "down") }

    /** What `subscribe` reports about new versions; null as from a service without updates. */
    @Volatile
    var update: JsonObject? = null

    /** What `subscribe` reports about the rules by network; null as from a service without them. */
    @Volatile
    var auto: JsonObject? = null

    private val sessions = CopyOnWriteArrayList<MemoryLink>()

    override fun connect(): Link {
        refuse?.let { throw ServiceUnavailableException(it) }
        val (client, server) = MemoryLink.pair()
        clientLinks += client
        sessions += server
        thread(isDaemon = true, name = "fake-service") { serve(server) }
        return client
    }

    /** Sends a state event on every open session. */
    fun pushState(newState: JsonObject) {
        state = newState
        pushEvent("state", newState)
    }

    /** Sends an update event on every open session. */
    fun pushUpdate(newUpdate: JsonObject) {
        update = newUpdate
        pushEvent("update", newUpdate)
    }

    /** Sends an event of the rules by network on every open session. */
    fun pushAuto(newAuto: JsonObject) {
        auto = newAuto
        pushEvent("auto", newAuto)
    }

    private fun pushEvent(name: String, body: JsonObject) {
        val line = buildJsonObject {
            put("event", name)
            put(name, body)
        }.toString() + "\n"
        pushRaw(line.encodeToByteArray())
    }

    /** Sends raw bytes on every open session. */
    fun pushRaw(bytes: ByteArray) {
        for (s in sessions) quietly { s.write(bytes, 0, bytes.size) }
    }

    /** Drops every connection, as a restart of the service does. */
    fun dropAll() {
        for (s in sessions) s.close()
        sessions.clear()
    }

    private fun serve(link: MemoryLink) {
        val reader = LineReader(link)
        try {
            while (true) {
                val len = reader.nextLine() ?: break
                val text = String(reader.buf, 0, len, Charsets.UTF_8)
                reader.consume()
                val request = Json.parseToJsonElement(text) as JsonObject
                val id = request["id"]!!.jsonPrimitive.long
                val method = request["method"]!!.jsonPrimitive.content
                val params = request["params"]?.takeUnless { it is JsonNull } as? JsonObject
                val seenNow = Seen(method, params, id)
                seen += seenNow
                val reply = when (method) {
                    "hello" -> Reply.Ok(
                        buildJsonObject {
                            put("protocol", protocol)
                            put("version", "0.1.0")
                        },
                    )
                    "subscribe" -> Reply.Ok(
                        buildJsonObject {
                            put("state", state)
                            update?.let { put("update", it) }
                            auto?.let { put("auto", it) }
                        },
                    )
                    else -> handler(seenNow)
                }
                val line = when (reply) {
                    is Reply.Ok -> answer(id, "result", reply.result)
                    is Reply.Err -> answer(id, "error", JsonPrimitive(reply.message))
                    is Reply.Raw -> reply.line
                    Reply.Silent -> continue
                }
                link.write(line, 0, line.size)
            }
        } catch (e: IOException) {
            // The client went away.
        } finally {
            link.close()
            sessions.remove(link)
        }
    }

    private fun answer(id: Long, key: String, value: JsonElement): ByteArray =
        (buildJsonObject {
            put("id", id)
            put(key, value)
        }.toString() + "\n").encodeToByteArray()
}

/** Runs [block], ignoring an [IOException] (a session that just closed). */
private inline fun quietly(block: () -> Unit) {
    try {
        block()
    } catch (e: IOException) {
        // Gone already.
    }
}

/** Base64 of [bytes], as the service writes it. */
fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

/** Bytes of the base64 string field [key] of [params]. */
fun JsonObject?.secret(key: String): ByteArray? =
    (this?.get(key) as? JsonPrimitive)?.takeIf { it.isString }?.content?.let { Base64.getDecoder().decode(it) }

/** Waits until [condition] holds, up to [millis]. */
fun eventually(millis: Long = 5_000, condition: () -> Boolean) {
    val deadline = System.currentTimeMillis() + millis
    while (!condition()) {
        if (System.currentTimeMillis() > deadline) throw AssertionError("condition not met in time")
        Thread.sleep(5)
    }
}
