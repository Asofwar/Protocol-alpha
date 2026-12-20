package io.github.asofwar.protocolalpha.desktop

import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.platform.win32.AccCtrl
import com.sun.jna.platform.win32.Advapi32
import com.sun.jna.platform.win32.Advapi32Util
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.WinBase
import com.sun.jna.platform.win32.WinError
import com.sun.jna.platform.win32.WinNT
import com.sun.jna.platform.win32.WinReg
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference
import com.sun.jna.win32.StdCallLibrary
import com.sun.jna.win32.W32APIOptions
import java.io.IOException

/**
 * Connects to the named pipe of the service on Windows, as
 * docs/desktop-service.md requires of a client:
 *
 * - access `GENERIC_READ | FILE_WRITE_DATA`, no more: the pipe's DACL gives
 *   users no `FILE_CREATE_PIPE_INSTANCE`, which `GENERIC_WRITE` includes.
 *   Windows drops that bit from a client's open, so `GENERIC_WRITE` would
 *   get in too, but the app asks only for what it uses;
 * - `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, so the server of the
 *   pipe cannot act as this user;
 * - before anything is sent, the owner of the pipe must be SYSTEM or the
 *   Administrators group: another owner means a program created the pipe
 *   while the service was not running, and it would receive the profiles.
 *
 * Plain Java can do neither of the last two (`RandomAccessFile` sets no
 * security flags and gives no handle to ask for the owner), hence JNA. The Foreign Function API would do too, but it is
 * final only from JDK 22, and the apps build on JDK 21.
 */
class WindowsPipeConnector(private val name: String = ServiceProtocol.WINDOWS_PIPE) : Connector {
    override fun connect(): Link {
        val k32 = Kernel32.INSTANCE
        val deadline = System.nanoTime() + BUSY_WAIT_NANOS
        while (true) {
            val handle = k32.CreateFile(
                name,
                WinNT.GENERIC_READ or WinNT.FILE_WRITE_DATA,
                0,
                null,
                WinNT.OPEN_EXISTING,
                SECURITY_SQOS_PRESENT or SECURITY_IDENTIFICATION,
                null,
            )
            if (handle != null && handle != WinBase.INVALID_HANDLE_VALUE) {
                val owner = try {
                    pipeOwner(handle)
                } catch (e: IOException) {
                    k32.CloseHandle(handle)
                    throw ServiceUnavailableException(Unavailability.FAILED)
                }
                if (!PipeOwner.isTrusted(owner)) {
                    k32.CloseHandle(handle)
                    throw ServiceUnavailableException(Unavailability.UNTRUSTED)
                }
                return PipeLink(handle)
            }
            when (Native.getLastError()) {
                WinError.ERROR_FILE_NOT_FOUND -> throw ServiceUnavailableException(
                    if (serviceInstalled()) Unavailability.NOT_RUNNING else Unavailability.NOT_INSTALLED,
                )
                WinError.ERROR_ACCESS_DENIED -> throw ServiceUnavailableException(Unavailability.NO_ACCESS)
                // Every instance is taken for a moment; the service always
                // creates the next one.
                WinError.ERROR_PIPE_BUSY -> if (System.nanoTime() > deadline) {
                    throw ServiceUnavailableException(Unavailability.NOT_RUNNING)
                } else {
                    Thread.sleep(BUSY_RETRY_MILLIS)
                }
                else -> throw ServiceUnavailableException(Unavailability.FAILED)
            }
        }
    }

    /** String SID of the owner of the pipe behind [handle]. */
    private fun pipeOwner(handle: WinNT.HANDLE): String {
        val owner = PointerByReference()
        val descriptor = PointerByReference()
        val rc = Advapi32.INSTANCE.GetSecurityInfo(
            handle,
            AccCtrl.SE_OBJECT_TYPE.SE_KERNEL_OBJECT,
            WinNT.OWNER_SECURITY_INFORMATION,
            owner,
            null,
            null,
            null,
            descriptor,
        )
        if (rc != WinError.ERROR_SUCCESS) throw IOException("cannot read the owner of the pipe")
        try {
            val sid = owner.value ?: throw IOException("the pipe has no owner")
            return Advapi32Util.convertSidToStringSid(WinNT.PSID(sid))
        } finally {
            descriptor.value?.let { Kernel32.INSTANCE.LocalFree(it) }
        }
    }

    /** The service `ProtocolAlpha` is registered with the service manager. */
    private fun serviceInstalled(): Boolean = runCatching {
        Advapi32Util.registryKeyExists(WinReg.HKEY_LOCAL_MACHINE, SERVICE_KEY)
    }.getOrDefault(true)

    private companion object {
        /** `SECURITY_SQOS_PRESENT` of `CreateFileW`. */
        const val SECURITY_SQOS_PRESENT = 0x00100000

        /** `SECURITY_IDENTIFICATION`: `SecurityIdentification << 16`. */
        const val SECURITY_IDENTIFICATION = 0x00010000

        const val BUSY_WAIT_NANOS = 2_000_000_000L
        const val BUSY_RETRY_MILLIS = 20L

        /** Where the service manager keeps the service of `alpha service install`. */
        const val SERVICE_KEY = """SYSTEM\CurrentControlSet\Services\ProtocolAlpha"""
    }
}

/** Progress of a write through `WriteFile`, which may write less than asked. */
internal object PipeWrites {
    /**
     * Bytes written after a call that reported [written] more of [len], with
     * [done] written before it. A call that wrote nothing, or reported more
     * than was left, fails: retrying it would spin forever under the lock.
     */
    fun advance(done: Int, len: Int, written: Int): Int {
        if (written <= 0 || written > len - done) throw IOException("pipe write made no progress")
        return done + written
    }
}

/** Which owners of the pipe are trusted; the rule of `access::is_privileged_owner`. */
internal object PipeOwner {
    /** LocalSystem. */
    const val SYSTEM = "S-1-5-18"

    /** The built-in Administrators group. */
    const val ADMINISTRATORS = "S-1-5-32-544"

    /** True for SYSTEM and Administrators only. */
    fun isTrusted(sid: String): Boolean = sid == SYSTEM || sid == ADMINISTRATORS
}

/** `ReadFile` and `WriteFile` on native buffers, which [PipeLink] wipes itself. */
private interface PipeIo : StdCallLibrary {
    @Suppress("FunctionName")
    fun ReadFile(file: WinNT.HANDLE, buffer: Pointer, toRead: Int, read: IntByReference, overlapped: Pointer?): Boolean

    @Suppress("FunctionName")
    fun WriteFile(file: WinNT.HANDLE, buffer: Pointer, toWrite: Int, written: IntByReference, overlapped: Pointer?): Boolean

    companion object {
        val INSTANCE: PipeIo = Native.load("kernel32", PipeIo::class.java, W32APIOptions.DEFAULT_OPTIONS)
    }
}

/**
 * A [Link] over a synchronous pipe handle. Windows runs the I/O of such a
 * handle one call at a time, so a blocked `ReadFile` would hold every write
 * back. The reader therefore polls `PeekNamedPipe` and reads only bytes that
 * are already there; the polls slow down to [MAX_POLL_MILLIS] while idle.
 *
 * Data goes through native buffers that are zeroed after each call: with
 * `byte[]` arguments JNA would leave copies of profiles in freed native memory.
 */
internal class PipeLink(private val handle: WinNT.HANDLE) : Link {
    private val lock = Any()
    private val readBuffer = Memory(READ_CHUNK.toLong())

    @Volatile
    private var closed = false

    override fun read(buf: ByteArray, off: Int, len: Int): Int {
        var pause = MIN_POLL_MILLIS
        while (true) {
            synchronized(lock) {
                if (closed) return -1
                val available = IntByReference()
                if (!Kernel32.INSTANCE.PeekNamedPipe(handle, null, 0, null, available, null)) {
                    return endOrFail()
                }
                if (available.value > 0) {
                    val want = minOf(len, available.value, READ_CHUNK)
                    val got = IntByReference()
                    if (!PipeIo.INSTANCE.ReadFile(handle, readBuffer, want, got, null)) return endOrFail()
                    readBuffer.read(0, buf, off, got.value)
                    readBuffer.clear(got.value.toLong())
                    return got.value
                }
            }
            Thread.sleep(pause)
            pause = minOf(pause * 2, MAX_POLL_MILLIS)
        }
    }

    override fun write(buf: ByteArray, off: Int, len: Int) {
        if (len == 0) return
        Memory(len.toLong()).use { native ->
            try {
                native.write(0, buf, off, len)
                synchronized(lock) {
                    if (closed) throw IOException("pipe closed")
                    var done = 0
                    while (done < len) {
                        val written = IntByReference()
                        if (!PipeIo.INSTANCE.WriteFile(handle, native.share(done.toLong()), len - done, written, null)) {
                            throw IOException("pipe write failed")
                        }
                        done = PipeWrites.advance(done, len, written.value)
                    }
                }
            } finally {
                native.clear()
            }
        }
    }

    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            Kernel32.INSTANCE.CloseHandle(handle)
            readBuffer.clear()
            readBuffer.close()
        }
    }

    /** -1 when the service closed its end, otherwise an exception. */
    private fun endOrFail(): Int = when (Native.getLastError()) {
        WinError.ERROR_BROKEN_PIPE, WinError.ERROR_PIPE_NOT_CONNECTED, WinError.ERROR_NO_DATA -> -1
        else -> throw IOException("pipe read failed")
    }

    private companion object {
        const val READ_CHUNK = 16 * 1024
        const val MIN_POLL_MILLIS = 2L
        const val MAX_POLL_MILLIS = 50L
    }
}
