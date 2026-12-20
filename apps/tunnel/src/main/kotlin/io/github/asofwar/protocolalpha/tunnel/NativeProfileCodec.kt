package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.KeyPair
import io.github.asofwar.protocolalpha.tunnel.api.ProfileCodec
import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile

/**
 * [ProfileCodec] backed by the Rust core, so keys and profiles follow the
 * rules of `alpha check-config`. Loads `libalpha_android.so` on first use.
 *
 * Every call is synchronous and quick; parsing runs no network I/O.
 */
public class NativeProfileCodec internal constructor(
    private val bridge: CodecBridge,
) : ProfileCodec {
    public constructor() : this(JniCodecBridge)

    override fun generateKeyPair(): KeyPair {
        val privateKey = bridge.generatePrivateKey()
        val publicKey = wipingOnFailure(privateKey) { publicKeyOf(privateKey) }
        return KeyPair(privateKey, publicKey)
    }

    override fun publicKeyOf(privateKey: ByteArray): String =
        rejectedAsProfileError { bridge.publicKeyOf(privateKey) }

    override fun generatePqKeyPair(): KeyPair {
        val pqPrivateKey = bridge.generatePqPrivateKey()
        val publicKey = wipingOnFailure(pqPrivateKey) { pqPublicKeyOf(pqPrivateKey) }
        return KeyPair(pqPrivateKey, publicKey)
    }

    override fun pqPublicKeyOf(pqPrivateKey: ByteArray): String =
        rejectedAsProfileError { bridge.pqPublicKeyOf(pqPrivateKey) }

    override fun parseProfile(name: String, toml: String): TunnelProfile {
        val parts = rejectedAsProfileError { bridge.parseProfile(toml) }
        val json = parts.getOrNull(0) as? String
        val privateKey = parts.getOrNull(1) as? ByteArray
        val psk = parts.getOrNull(2) as? ByteArray
        val pqPrivateKey = parts.getOrNull(3) as? ByteArray
        // Exactly four parts: anything else is a library of another version.
        if (parts.size != 4 || json == null || privateKey == null ||
            (parts[2] != null && psk == null) || (parts[3] != null && pqPrivateKey == null)
        ) {
            for (part in parts) (part as? ByteArray)?.fill(0)
            throw ProfileError("unexpected profile from the core")
        }
        // The new profile owns the arrays; they are wiped only if it is not built.
        return wipingOnFailure(privateKey, psk, pqPrivateKey) {
            ProfileJson.decode(name, json, privateKey, psk, pqPrivateKey)
        }
    }

    override fun toToml(profile: TunnelProfile): String =
        rejectedAsProfileError {
            bridge.toToml(
                ProfileJson.encode(profile), profile.privateKey, profile.peer.psk, profile.pqPrivateKey,
            )
        }
}

/** The key and profile functions of [NativeBridge]; unit tests pass a fake. */
internal interface CodecBridge {
    fun generatePrivateKey(): ByteArray

    fun publicKeyOf(privateKey: ByteArray): String

    fun generatePqPrivateKey(): ByteArray

    fun pqPublicKeyOf(pqPrivateKey: ByteArray): String

    fun parseProfile(toml: String): Array<Any?>

    fun toToml(profileJson: String, privateKey: ByteArray, psk: ByteArray?, pqPrivateKey: ByteArray?): String
}

private object JniCodecBridge : CodecBridge {
    override fun generatePrivateKey(): ByteArray = NativeBridge.generatePrivateKey()

    override fun publicKeyOf(privateKey: ByteArray): String = NativeBridge.publicKeyOf(privateKey)

    override fun generatePqPrivateKey(): ByteArray = NativeBridge.generatePqPrivateKey()

    override fun pqPublicKeyOf(pqPrivateKey: ByteArray): String = NativeBridge.pqPublicKeyOf(pqPrivateKey)

    override fun parseProfile(toml: String): Array<Any?> = NativeBridge.parseProfile(toml)

    override fun toToml(
        profileJson: String,
        privateKey: ByteArray,
        psk: ByteArray?,
        pqPrivateKey: ByteArray?,
    ): String = NativeBridge.toToml(profileJson, privateKey, psk, pqPrivateKey)
}

/**
 * Runs [block], turning the core's [IllegalArgumentException] into a
 * [ProfileError]. Its message names the field and never a key (jni_api.rs).
 */
private inline fun <T> rejectedAsProfileError(block: () -> T): T =
    try {
        block()
    } catch (e: IllegalArgumentException) {
        throw ProfileError(e.message ?: "invalid profile")
    }

/** Runs [block]; if it throws, wipes [keys] first. */
private inline fun <T> wipingOnFailure(vararg keys: ByteArray?, block: () -> T): T =
    try {
        block()
    } catch (e: Throwable) {
        for (key in keys) key?.fill(0)
        throw e
    }
