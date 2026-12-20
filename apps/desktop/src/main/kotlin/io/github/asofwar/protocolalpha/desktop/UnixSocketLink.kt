package io.github.asofwar.protocolalpha.desktop

import java.io.IOException
import java.net.ConnectException
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.Path

/**
 * Connects to the Unix socket of the service on Linux and macOS (JDK 16+).
 * Only root and the service group can open it (docs/desktop-service.md); the
 * socket lives in a directory only root can change, so no owner check is
 * needed, unlike the pipe on Windows.
 *
 * Why a connection fails is told apart before connecting, with the same
 * permission checks the kernel makes, instead of from exception messages,
 * which the OS words in the user's language.
 */
class UnixSocketConnector(
    private val socket: Path,
    /** Whether the service is installed at all, for a clearer message. */
    private val installed: () -> Boolean = { true },
) : Connector {
    override fun connect(): Link {
        val dir = socket.parent
        if (dir != null && Files.isDirectory(dir) && !Files.isExecutable(dir)) {
            throw ServiceUnavailableException(Unavailability.NO_ACCESS)
        }
        if (!Files.exists(socket)) {
            throw ServiceUnavailableException(
                if (installed()) Unavailability.NOT_RUNNING else Unavailability.NOT_INSTALLED,
            )
        }
        if (!Files.isWritable(socket)) throw ServiceUnavailableException(Unavailability.NO_ACCESS)
        val channel = SocketChannel.open(StandardProtocolFamily.UNIX)
        try {
            channel.connect(UnixDomainSocketAddress.of(socket))
        } catch (e: ConnectException) {
            // A socket file that nobody listens on: the service stopped.
            channel.close()
            throw ServiceUnavailableException(Unavailability.NOT_RUNNING)
        } catch (e: IOException) {
            channel.close()
            throw ServiceUnavailableException(Unavailability.FAILED)
        }
        return ChannelLink(channel)
    }
}

/**
 * A [Link] over a connected blocking [SocketChannel]. No streams from
 * `Channels.newInputStream`: they lock the channel for a blocked read, which
 * would stall every write meanwhile.
 */
internal class ChannelLink(private val channel: SocketChannel) : Link {
    override fun read(buf: ByteArray, off: Int, len: Int): Int =
        try {
            channel.read(ByteBuffer.wrap(buf, off, len))
        } catch (e: IOException) {
            if (!channel.isOpen) -1 else throw e
        }

    override fun write(buf: ByteArray, off: Int, len: Int) {
        val buffer = ByteBuffer.wrap(buf, off, len)
        while (buffer.hasRemaining()) channel.write(buffer)
    }

    override fun close() {
        channel.close()
    }
}

/** Paths that show the service is installed, per OS (docs/desktop-service.md). */
internal object InstallMarkers {
    /** Linux: the systemd unit of the documented manual setup. */
    val LINUX: List<Path> = listOf(
        Path.of("/etc/systemd/system/alpha-service.service"),
        Path.of("/usr/lib/systemd/system/alpha-service.service"),
        Path.of("/lib/systemd/system/alpha-service.service"),
    )

    /** macOS: the launchd job that `alpha service install` writes. */
    val MACOS: List<Path> = listOf(Path.of("/Library/LaunchDaemons/io.github.asofwar.protocolalpha.plist"))

    /** True when any of [paths] exists. */
    fun any(paths: List<Path>): Boolean = paths.any { Files.exists(it) }
}
