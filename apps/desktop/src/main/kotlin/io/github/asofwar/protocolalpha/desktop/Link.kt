package io.github.asofwar.protocolalpha.desktop

import java.io.Closeable

/**
 * One open connection to the service: a byte stream in both directions. A
 * reader thread calls [read] while other threads call [write]; [close] from any
 * thread ends a blocked [read] with -1 or an exception.
 */
interface Link : Closeable {
    /** Reads up to [len] bytes into [buf] at [off]; blocks; -1 at the end of the stream. */
    fun read(buf: ByteArray, off: Int, len: Int): Int

    /** Writes [len] bytes of [buf] from [off]. */
    fun write(buf: ByteArray, off: Int, len: Int)

    override fun close()
}

/** Opens a new [Link] to the service; throws [ServiceUnavailableException] when it cannot. */
fun interface Connector {
    /** Connects once; no retries. */
    fun connect(): Link
}
