package io.github.asofwar.protocolalpha.tunnel.api

/** Length of an X25519 private key and of a pre-shared key, in bytes. */
public const val KEY_LEN: Int = 32

/** Length of an ML-KEM-768 private key, kept as its seed `d || z` (FIPS 203), in bytes. */
public const val PQ_SEED_LEN: Int = 64

/** Padding of data packets, `padding` in `[interface]` (SPEC.md §8.1). */
public enum class Padding { NONE, BUCKET, RANDOM }

/** Transport mode of a peer, `transport` in `[[peer]]` (SPEC.md §12.8). */
public enum class TransportMode { UDP, HTTPS, AUTO }

/** Transport the tunnel currently runs on. */
public enum class Transport { UDP, HTTPS }

/**
 * One tunnel as the apps keep it: the same fields as an `alpha-cli` config
 * (`[interface]` plus one `[[peer]]`), with the keys inside instead of in
 * files, and the per-app split of Android's `VpnService`.
 *
 * The keys are byte arrays so their owner can wipe them: call [wipe] once a
 * copy is no longer needed. [toString] never prints them (CLAUDE.md §6.6).
 * With [pqPrivateKey] and [PeerProfile.pqPublicKey] both set the tunnel uses
 * the post-quantum handshake v0.2 (SPEC.md §4.7), as `alpha up` does.
 * Rules (address syntax, MTU range, key lengths) are checked by the Rust core,
 * the same as `alpha check-config`; see [ProfileCodec.parseProfile].
 */
public class TunnelProfile(
    /** Name shown in the UI; not sent anywhere. */
    public val name: String,
    /** Own X25519 private key, [KEY_LEN] bytes. */
    public val privateKey: ByteArray,
    /** Tunnel addresses in CIDR form, for example `10.77.0.2/32`. */
    public val addresses: List<String>,
    /** DNS servers used while the tunnel is up; empty keeps the system ones. */
    public val dns: List<String> = emptyList(),
    /** Tunnel MTU; `null` means the default of the core (1380). */
    public val mtu: Int? = null,
    /** Padding mode; `null` means the default ([Padding.BUCKET]). */
    public val padding: Padding? = null,
    /** The server. */
    public val peer: PeerProfile,
    /** Only these apps (package names) use the tunnel; empty means all. */
    public val includedApps: List<String> = emptyList(),
    /** These apps bypass the tunnel. Cannot be combined with [includedApps]. */
    public val excludedApps: List<String> = emptyList(),
    /**
     * Own ML-KEM-768 private key as its seed, [PQ_SEED_LEN] bytes (SPEC.md §3,
     * §4.7); `null` without post-quantum keys. A secret, like [privateKey].
     */
    public val pqPrivateKey: ByteArray? = null,
) {
    /** Returns a copy with the given fields changed; keys are copied, not shared. */
    public fun copy(
        name: String = this.name,
        privateKey: ByteArray = this.privateKey,
        addresses: List<String> = this.addresses,
        dns: List<String> = this.dns,
        mtu: Int? = this.mtu,
        padding: Padding? = this.padding,
        peer: PeerProfile = this.peer,
        includedApps: List<String> = this.includedApps,
        excludedApps: List<String> = this.excludedApps,
        pqPrivateKey: ByteArray? = this.pqPrivateKey,
    ): TunnelProfile = TunnelProfile(
        name, privateKey.copyOf(), addresses, dns, mtu, padding, peer.copy(),
        includedApps, excludedApps, pqPrivateKey?.copyOf(),
    )

    /** Overwrites the private keys and the pre-shared key with zeros. */
    public fun wipe() {
        privateKey.fill(0)
        pqPrivateKey?.fill(0)
        peer.wipe()
    }

    override fun equals(other: Any?): Boolean =
        other is TunnelProfile &&
            name == other.name &&
            privateKey.contentEquals(other.privateKey) &&
            addresses == other.addresses &&
            dns == other.dns &&
            mtu == other.mtu &&
            padding == other.padding &&
            peer == other.peer &&
            includedApps == other.includedApps &&
            excludedApps == other.excludedApps &&
            pqPrivateKey.contentEquals(other.pqPrivateKey)

    override fun hashCode(): Int {
        // Keys stay out of the hash: it may end up in logs or crash reports.
        var result = name.hashCode()
        result = 31 * result + addresses.hashCode()
        result = 31 * result + peer.hashCode()
        return result
    }

    override fun toString(): String =
        "TunnelProfile(name=$name, privateKey=<redacted>, addresses=$addresses, dns=$dns, " +
            "mtu=$mtu, padding=$padding, peer=$peer, includedApps=$includedApps, " +
            "excludedApps=$excludedApps, " +
            "pqPrivateKey=${if (pqPrivateKey == null) "null" else "<redacted>"})"
}

/** The `[[peer]]` section of a [TunnelProfile]: the server. */
public class PeerProfile(
    /** Server's X25519 public key in base64. */
    public val publicKey: String,
    /** Optional pre-shared key, [KEY_LEN] bytes. */
    public val psk: ByteArray? = null,
    /** UDP address `ip:port`; `null` when the server is reached over HTTPS only. */
    public val endpoint: String? = null,
    /** HTTPS transport address `host[:port]` (SPEC.md §12), port 443 by default. */
    public val httpsEndpoint: String? = null,
    /** Own secret WebSocket path; `null` derives it from [publicKey] (SPEC.md §12.3). */
    public val httpsPath: String? = null,
    /** Transport mode; `null` picks it from the addresses as `alpha-cli` does. */
    public val transport: TransportMode? = null,
    /** Prefixes routed into the tunnel, for example `0.0.0.0/0` and `::/0`. */
    public val allowedIps: List<String>,
    /** Keepalive interval in seconds; `null` means the default (25). */
    public val keepalive: Int? = null,
    /**
     * Server's ML-KEM-768 public key in base64 (1184 bytes, SPEC.md §4.7);
     * `null` keeps the handshake v0.1. Needs [TunnelProfile.pqPrivateKey].
     */
    public val pqPublicKey: String? = null,
    /** Sole HTTPS trust anchor for this peer, a base64 DER certificate (SPEC.md §12.2). */
    public val httpsCaDer: String? = null,
) {
    /** Returns a copy with the given fields changed; the PSK is copied, not shared. */
    public fun copy(
        publicKey: String = this.publicKey,
        psk: ByteArray? = this.psk,
        endpoint: String? = this.endpoint,
        httpsEndpoint: String? = this.httpsEndpoint,
        httpsPath: String? = this.httpsPath,
        transport: TransportMode? = this.transport,
        allowedIps: List<String> = this.allowedIps,
        keepalive: Int? = this.keepalive,
        pqPublicKey: String? = this.pqPublicKey,
        httpsCaDer: String? = this.httpsCaDer,
    ): PeerProfile = PeerProfile(
        publicKey, psk?.copyOf(), endpoint, httpsEndpoint, httpsPath, transport, allowedIps,
        keepalive, pqPublicKey, httpsCaDer,
    )

    /** Overwrites the pre-shared key with zeros. */
    public fun wipe() {
        psk?.fill(0)
    }

    override fun equals(other: Any?): Boolean =
        other is PeerProfile &&
            publicKey == other.publicKey &&
            psk.contentEquals(other.psk) &&
            endpoint == other.endpoint &&
            httpsEndpoint == other.httpsEndpoint &&
            httpsPath == other.httpsPath &&
            transport == other.transport &&
            allowedIps == other.allowedIps &&
            keepalive == other.keepalive &&
            pqPublicKey == other.pqPublicKey &&
            httpsCaDer == other.httpsCaDer

    override fun hashCode(): Int {
        var result = publicKey.hashCode()
        result = 31 * result + (endpoint?.hashCode() ?: 0)
        result = 31 * result + (httpsEndpoint?.hashCode() ?: 0)
        result = 31 * result + allowedIps.hashCode()
        result = 31 * result + (pqPublicKey?.hashCode() ?: 0)
        result = 31 * result + (httpsCaDer?.hashCode() ?: 0)
        return result
    }

    override fun toString(): String =
        "PeerProfile(publicKey=$publicKey, psk=${if (psk == null) "null" else "<redacted>"}, " +
            "endpoint=$endpoint, httpsEndpoint=$httpsEndpoint, " +
            "httpsPath=${if (httpsPath == null) "null" else "<set>"}, transport=$transport, " +
            "allowedIps=$allowedIps, keepalive=$keepalive, " +
            "pqPublicKey=${pqPublicKey?.let { "${it.take(8)}...(${it.length} chars)" } ?: "null"})"
}
