package io.github.asofwar.protocolalpha.tunnel.api

import kotlinx.coroutines.flow.StateFlow

/**
 * State of the tunnel as the UI shows it. [name] is the [TunnelProfile.name]
 * of the tunnel, so the UI can tell which one runs even when the system
 * (always-on VPN) or a quick settings tile started it.
 */
public sealed interface TunnelState {
    /** No tunnel. */
    public data object Down : TunnelState

    /** Starting: the interface is being set up or the first handshake is running. */
    public data class Connecting(val name: String) : TunnelState

    /**
     * A session with the server is established and carries traffic over
     * [transport]. [dnsApplied] is false when the system does not use the DNS
     * servers of the profile: names may be looked up around the tunnel.
     */
    public data class Up(
        val name: String,
        val transport: Transport,
        val dnsApplied: Boolean = true,
    ) : TunnelState

    /**
     * The tunnel stopped or could not start; [message] is safe to show (no
     * secrets). [name] is `null` when no profile was known (a system start
     * without a profile).
     */
    public data class Error(val name: String?, val message: String) : TunnelState
}

/** Counters of the running tunnel. */
public data class TunnelStats(
    /** Bytes of IP packets received from the tunnel. */
    val rxBytes: Long,
    /** Bytes of IP packets sent into the tunnel. */
    val txBytes: Long,
    /** Wall-clock time of the last completed handshake (ms since the epoch), or `null`. */
    val lastHandshakeMs: Long?,
    /** Transport in use, or `null` when there is no session. */
    val transport: Transport?,
    /** Current server address with its transport, such as `udp://203.0.113.1:51820`, or `null`. */
    val endpoint: String?,
) {
    public companion object {
        /** Counters of a tunnel that is down. */
        public val EMPTY: TunnelStats = TunnelStats(0, 0, null, null, null)
    }
}

/**
 * Runs one tunnel at a time. Implemented by `:tunnel` on Android (VpnService
 * plus the Rust core) and by the desktop service client (T-20).
 */
public interface TunnelBackend {
    /** Current state; starts as [TunnelState.Down]. */
    public val state: StateFlow<TunnelState>

    /**
     * Starts [profile], replacing a running tunnel. The backend keeps its own
     * copy of the keys; the caller may [TunnelProfile.wipe] its profile after
     * this returns. Failures end in [TunnelState.Error], not in an exception.
     * On Android the VPN permission must already be granted.
     */
    public suspend fun start(profile: TunnelProfile)

    /** Stops the tunnel and returns once it is [TunnelState.Down]. */
    public suspend fun stop()

    /** Current counters; [TunnelStats.EMPTY] while down. */
    public fun stats(): TunnelStats
}

/**
 * A fresh key pair: X25519 from [ProfileCodec.generateKeyPair] or ML-KEM-768
 * from [ProfileCodec.generatePqKeyPair]. Wipe [privateKey] once it is stored.
 */
public class KeyPair(
    /** Private key: [KEY_LEN] bytes for X25519, the [PQ_SEED_LEN]-byte seed for ML-KEM-768. */
    public val privateKey: ByteArray,
    /** Public key in base64, as the server's config expects it. */
    public val publicKey: String,
) {
    override fun toString(): String = "KeyPair(privateKey=<redacted>, publicKey=$publicKey)"
}

/** A profile or a key that the Rust core rejected; [message] names the field, never a secret. */
public class ProfileError(message: String) : Exception(message)

/**
 * Keys and the profile text format. Backed by the Rust core so that the rules
 * are the same as in `alpha check-config`.
 */
public interface ProfileCodec {
    /** Generates a key pair from the system CSPRNG. */
    public fun generateKeyPair(): KeyPair

    /** Public key (base64) of [privateKey]; throws [ProfileError] on a wrong length. */
    public fun publicKeyOf(privateKey: ByteArray): String

    /**
     * Generates an ML-KEM-768 key pair (SPEC.md §3, §4.7) from the system
     * CSPRNG: the private key is its [PQ_SEED_LEN]-byte seed, for
     * [TunnelProfile.pqPrivateKey]; the public key (1184 bytes in base64)
     * goes to the server's `pq_public_key` for this client.
     */
    public fun generatePqKeyPair(): KeyPair

    /**
     * ML-KEM-768 public key (base64, 1184 bytes) of the [PQ_SEED_LEN]-byte
     * seed [pqPrivateKey]; throws [ProfileError] on a wrong length.
     */
    public fun pqPublicKeyOf(pqPrivateKey: ByteArray): String

    /**
     * Parses and checks a profile in TOML: the `alpha-cli` config format with
     * `private_key`, `pq_private_key` and `psk` in base64 inside, plus `dns`,
     * `included_apps` and `excluded_apps`. Throws [ProfileError].
     */
    public fun parseProfile(name: String, toml: String): TunnelProfile

    /** Writes [profile] in the format [parseProfile] reads, keys included. */
    public fun toToml(profile: TunnelProfile): String
}
