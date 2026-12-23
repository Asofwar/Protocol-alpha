package io.github.asofwar.protocolalpha.desktop

import java.io.IOException

/**
 * Constants of the control channel of `alpha service`
 * (`crates/alpha-cli/src/service/protocol.rs`, docs/desktop-service.md).
 * They must match the Rust side.
 */
internal object ServiceProtocol {
    /** The protocol this app speaks; `hello` reports the service's. */
    const val VERSION: Long = 1

    /** Longest line either side accepts, newline included (`MAX_LINE`). */
    const val MAX_LINE: Int = 96 * 1024

    /** Longest profile or stored blob in bytes (`MAX_PROFILE_LEN`). */
    const val MAX_PROFILE_LEN: Int = 64 * 1024

    /** Path of the control socket on Linux (`defaults::LINUX`). */
    const val LINUX_SOCKET: String = "/run/alpha/control.sock"

    /** Path of the control socket on macOS (`defaults::MACOS`). */
    const val MACOS_SOCKET: String = "/var/run/alpha/control.sock"

    /** Name of the control pipe on Windows (`defaults::PIPE_NAME`). */
    const val WINDOWS_PIPE: String = """\\.\pipe\ProtectedPrefix\Administrators\ProtocolAlpha\control"""

    /** The store's answer for a missing profile (`StoreError::NotFound`). */
    const val NO_SUCH_PROFILE: String = "no such profile"

    /** The answer of an older service to a method it does not have. */
    const val UNKNOWN_METHOD: String = "unknown method"
}

/** Why the app cannot talk to the service. */
enum class Unavailability {
    /** The service is not installed on this computer. */
    NOT_INSTALLED,

    /** The service is installed but not running (or still starting). */
    NOT_RUNNING,

    /** The service runs, but this user may not open its channel. */
    NO_ACCESS,

    /**
     * Something other than the service holds the channel (Windows: the pipe's
     * owner is neither SYSTEM nor Administrators). Nothing is sent to it.
     */
    UNTRUSTED,

    /** The service speaks another protocol version; one side needs an update. */
    INCOMPATIBLE,

    /** Another failure; no details, since they could carry secrets. */
    FAILED,
}

/** The service cannot be reached for [reason]; the message is safe to show. */
class ServiceUnavailableException(val reason: Unavailability) :
    IOException("the alpha service is unavailable: ${reason.name.lowercase()}")

/**
 * The service answered with an error. Its texts name a field or a state and
 * never a key (`crates/alpha-cli/src/service`), so [message] is safe to show.
 */
class ServiceCallException(message: String) : IOException(message)

/** A line longer than [ServiceProtocol.MAX_LINE] arrived; the connection is dropped. */
internal class LineTooLongException : IOException("line too long")
