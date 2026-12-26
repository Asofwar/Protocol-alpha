package io.github.asofwar.protocolalpha.desktop

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.future.await
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.IOException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Whether the app can talk to the service. */
sealed interface ServiceStatus {
    /** The first connection attempt is still running. */
    data object Connecting : ServiceStatus

    /** Connected; [version] is the version of `alpha` behind the service. */
    data class Connected(val version: String) : ServiceStatus

    /** Not connected for [reason]; the connection retries on its own. */
    data class Unavailable(val reason: Unavailability) : ServiceStatus
}

/** Delays between connection attempts: doubling from [first] up to [max]. */
class Backoff(private val first: Long = 250, private val max: Long = 5_000) {
    private var next = first

    /** The delay before the next attempt. */
    fun next(): Long = next.also { next = minOf(it * 2, max) }

    /** Starts again from [first] after a good connection. */
    fun reset() {
        next = first
    }
}

/**
 * A client of the control channel of `alpha service` (docs/desktop-service.md):
 * JSON lines with request ids, one reader that routes answers to their calls
 * and `state` events to [events], and a supervisor that reconnects with
 * [Backoff] whenever the service goes away (restart, update, crash).
 *
 * Each call runs on the current connection; while there is none it fails at
 * once with [ServiceUnavailableException], and [status] says why. The service
 * answers the requests of one connection in order, so the app keeps two: one
 * for `up` and `down`, which may take seconds, and one for the quick calls.
 *
 * With [subscribe] the connection asks for state events after every connect
 * and puts the current state into [events] too, so a listener never misses a
 * change across a reconnect. The same goes for [updates] and [auto].
 */
class ServiceConnection(
    private val connector: Connector,
    scope: CoroutineScope,
    private val subscribe: Boolean = false,
    private val backoff: Backoff = Backoff(),
    private val callTimeoutMillis: Long = DEFAULT_CALL_TIMEOUT_MILLIS,
) : AutoCloseable {
    private val statusState = MutableStateFlow<ServiceStatus>(ServiceStatus.Connecting)
    // A slow listener must not stall the reader or leave the replayed state stale.
    private val eventFlow = MutableSharedFlow<JsonObject>(
        replay = 1,
        extraBufferCapacity = 64,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    private val updateState = MutableStateFlow<JsonObject?>(null)
    private val autoState = MutableStateFlow<JsonObject?>(null)
    private val nextId = AtomicLong(1)

    @Volatile
    private var session: Session? = null

    @Volatile
    private var closed = false

    /** Whether the service is reachable. */
    val status: StateFlow<ServiceStatus> = statusState.asStateFlow()

    /** The latest `state` is replayed. Slow listeners can miss intermediate states when the buffer fills. */
    val events: SharedFlow<JsonObject> = eventFlow.asSharedFlow()

    /** What the service last said about new versions of the client; null when it does not look for them. */
    val updates: StateFlow<JsonObject?> = updateState.asStateFlow()

    /** `AutoStatus` of the service, the rules by network; null when it cannot follow the network. */
    val auto: StateFlow<JsonObject?> = autoState.asStateFlow()

    private val job: Job = scope.launch(Dispatchers.IO) { supervise(this) }

    /**
     * Calls [method] and returns its answer, which the caller closes (it may
     * hold secrets). Throws [ServiceCallException] when the service answered
     * with an error and [ServiceUnavailableException] when it cannot be reached.
     * The caller wipes the arrays in [secrets] and [arrays] (see [objectBytes]).
     */
    suspend fun call(
        method: String,
        params: Map<String, JsonElement> = emptyMap(),
        secrets: Map<String, ByteArray?> = emptyMap(),
        arrays: Map<String, List<ByteArray>> = emptyMap(),
    ): Answer {
        val future = withContext(Dispatchers.IO) { send(method, params, secrets, arrays) }
        val answer = withTimeoutOrNull(callTimeoutMillis) {
            try {
                future.await()
            } catch (e: CancellationException) {
                abandon(future)
                throw e
            }
        } ?: run {
            abandon(future)
            throw IOException("the alpha service did not answer in time")
        }
        return checked(answer)
    }

    /**
     * [call] for the synchronous interfaces of `:ui` (`ProfileCodec`,
     * `BlobStorage`): blocks the calling thread until the answer arrives.
     * Calls on this connection are quick (no `up` or `down` on it).
     */
    fun callBlocking(
        method: String,
        params: Map<String, JsonElement> = emptyMap(),
        secrets: Map<String, ByteArray?> = emptyMap(),
    ): Answer {
        val future = send(method, params, secrets)
        val answer = try {
            future.get(callTimeoutMillis, TimeUnit.MILLISECONDS)
        } catch (e: TimeoutException) {
            abandon(future)
            throw IOException("the alpha service did not answer in time")
        } catch (e: InterruptedException) {
            abandon(future)
            Thread.currentThread().interrupt()
            throw IOException("interrupted while waiting for the alpha service")
        } catch (e: ExecutionException) {
            throw e.cause as? IOException ?: IOException("the alpha service call failed")
        }
        return checked(answer)
    }

    /** Stops reconnecting and closes the current connection. */
    override fun close() {
        closed = true
        job.cancel()
        session?.end(ServiceUnavailableException(Unavailability.NOT_RUNNING))
    }

    /** Gives up on [future]; an answer that won the race is wiped. */
    private fun abandon(future: CompletableFuture<Answer>) {
        if (!future.cancel(false)) runCatching { future.getNow(null) }.getOrNull()?.close()
    }

    private fun checked(answer: Answer): Answer {
        val error = answer.error
        if (error != null || answer.result == null) {
            answer.close()
            throw ServiceCallException(error ?: "malformed answer")
        }
        return answer
    }

    /** Writes one request and returns the future of its answer. */
    private fun send(
        method: String,
        params: Map<String, JsonElement>,
        secrets: Map<String, ByteArray?>,
        arrays: Map<String, List<ByteArray>> = emptyMap(),
    ): CompletableFuture<Answer> {
        val current = session ?: throw unavailable()
        val id = nextId.getAndIncrement()
        val future = PendingCall(method)
        current.pending[id] = future
        // An answer that arrives after the caller gave up is wiped, not kept.
        future.whenComplete { answer, _ ->
            current.pending.remove(id)
            if (future.isCancelled) answer?.close()
        }
        val line = requestLine(id, method, params, secrets, arrays)
        try {
            current.write(line)
        } catch (e: IOException) {
            current.end(ServiceUnavailableException(Unavailability.NOT_RUNNING))
            future.completeExceptionally(ServiceUnavailableException(Unavailability.NOT_RUNNING))
        } finally {
            line.fill(0)
        }
        // The session may have ended between the lookup and the registration.
        if (!current.open) future.completeExceptionally(ServiceUnavailableException(Unavailability.NOT_RUNNING))
        return future
    }

    private fun unavailable(): ServiceUnavailableException {
        val status = statusState.value
        return ServiceUnavailableException(
            if (status is ServiceStatus.Unavailable) status.reason else Unavailability.NOT_RUNNING,
        )
    }

    private suspend fun supervise(scope: CoroutineScope) {
        while (scope.isActive && !closed) {
            val link = try {
                runInterruptible { connector.connect() }
            } catch (e: ServiceUnavailableException) {
                statusState.value = ServiceStatus.Unavailable(e.reason)
                delay(backoff.next())
                continue
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                statusState.value = ServiceStatus.Unavailable(Unavailability.FAILED)
                delay(backoff.next())
                continue
            }
            val current = Session(link)
            session = current
            val reader = scope.launch(Dispatchers.IO) { current.readLoop() }
            var retryDelay: Long? = null
            try {
                // `hello` is answered at once by a live service; a listener that
                // is going away may take the connection and never answer.
                val version = withTimeout(minOf(callTimeoutMillis, HANDSHAKE_TIMEOUT_MILLIS)) { handshake(current) }
                if (version == null) {
                    statusState.value = ServiceStatus.Unavailable(Unavailability.INCOMPATIBLE)
                    retryDelay = INCOMPATIBLE_RETRY_MILLIS
                } else {
                    statusState.value = ServiceStatus.Connected(version)
                    backoff.reset()
                    reader.join()
                }
            } catch (e: TimeoutCancellationException) {
                // No answer to `hello`; retry below.
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // The connection broke during the handshake; retry below.
            } finally {
                session = null
                current.end(ServiceUnavailableException(Unavailability.NOT_RUNNING))
                reader.cancel()
            }
            if (!scope.isActive || closed) break
            if (statusState.value !is ServiceStatus.Unavailable) {
                statusState.value = ServiceStatus.Unavailable(Unavailability.NOT_RUNNING)
            }
            delay(retryDelay ?: backoff.next())
        }
    }

    /** `hello` and, with [subscribe], `subscribe`; null on another protocol version. */
    private suspend fun handshake(current: Session): String? {
        val hello = call("hello")
        val (protocol, version) = hello.use {
            val result = it.result!!
            (result["protocol"] as? JsonPrimitive)?.longOrNull to (result.stringOrNull("version") ?: "?")
        }
        if (protocol != ServiceProtocol.VERSION) {
            current.end(ServiceUnavailableException(Unavailability.INCOMPATIBLE))
            return null
        }
        if (subscribe) call("subscribe").close()
        return version
    }

    private class PendingCall(val method: String) : CompletableFuture<Answer>()

    /** One open connection. */
    private inner class Session(private val link: Link) {
        val pending = ConcurrentHashMap<Long, PendingCall>()
        private val writeLock = ReentrantLock()

        @Volatile
        var open = true
            private set

        fun write(line: ByteArray) {
            if (!open) throw IOException("connection closed")
            writeLock.withLock { link.write(line, 0, line.size) }
        }

        /** Reads lines until the connection ends, then fails what is still pending. */
        fun readLoop() {
            val reader = LineReader(link)
            try {
                while (open) {
                    val len = reader.nextLine() ?: break
                    val answer = AnswerParser.parse(reader.buf, len)
                    reader.consume()
                    // A line that is not one of the protocol's is ignored; a call
                    // waiting for it ends with its timeout.
                    if (answer != null) route(answer)
                }
            } catch (e: IOException) {
                // A broken or closed connection, or a line over the limit.
            } finally {
                reader.wipe()
                end(ServiceUnavailableException(Unavailability.NOT_RUNNING))
            }
        }

        private fun route(answer: Answer) {
            val event = answer.event
            if (event != null) {
                answer.close()
                val state = answer.json["state"] as? JsonObject
                if (event == "state" && state != null) eventFlow.tryEmit(state)
                if (event == "update" || event == "auto") noteStatus(answer.json)
                return
            }
            val id = answer.id
            val future = if (id != null) pending.remove(id) else null
            // Apply the snapshot here: the next line may arrive before handshake resumes.
            if (answer.error == null) {
                answer.result?.let { noteStatus(it, snapshot = future?.method == "subscribe") }
            }
            if (future == null || !future.complete(answer)) answer.close()
        }

        private fun noteStatus(json: JsonObject, snapshot: Boolean = false) {
            val update = json["update"] as? JsonObject
            val auto = json["auto"] as? JsonObject
            if (snapshot || update != null) updateState.value = update
            if (snapshot || auto != null) autoState.value = auto
            if (snapshot) (json["state"] as? JsonObject)?.let { eventFlow.tryEmit(it) }
        }

        /** Closes the link and fails every pending call with [cause]. */
        fun end(cause: IOException) {
            open = false
            try {
                link.close()
            } catch (e: IOException) {
                // Closed already, or broken; either way it is gone.
            }
            for (id in pending.keys.toList()) pending.remove(id)?.completeExceptionally(cause)
        }
    }

    private companion object {
        const val DEFAULT_CALL_TIMEOUT_MILLIS = 30_000L

        /** Longest wait for `hello` and `subscribe` after a connect. */
        const val HANDSHAKE_TIMEOUT_MILLIS = 5_000L

        /** A service of another protocol version stays so until it is updated. */
        const val INCOMPATIBLE_RETRY_MILLIS = 30_000L
    }
}
