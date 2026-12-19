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

    override fun parseProfile(name: String, toml: String): TunnelProfile {
        val parts = rejectedAsProfileError { bridge.parseProfile(toml) }
        val json = parts.getOrNull(0) as? String
        val privateKey = parts.getOrNull(1) as? ByteArray
        val psk = parts.getOrNull(2) as? ByteArray
        if (parts.size != 3 || json == null || privateKey == null || (parts[2] != null && psk == null)) {
            for (part in parts) (part as? ByteArray)?.fill(0)
            throw ProfileError("unexpected profile from the core")
        }
        // The new profile owns the arrays; they are wiped only if it is not built.
        return wipingOnFailure(privateKey, psk) { ProfileJson.decode(name, json, privateKey, psk) }
    }

    override fun toToml(profile: TunnelProfile): String =
        rejectedAsProfileError {
            bridge.toToml(ProfileJson.encode(profile), profile.privateKey, profile.peer.psk)
        }
}

/** The key and profile functions of [NativeBridge]; unit tests pass a fake. */
internal interface CodecBridge {
    fun generatePrivateKey(): ByteArray

    fun publicKeyOf(privateKey: ByteArray): String

    fun parseProfile(toml: String): Array<Any?>

    fun toToml(profileJson: String, privateKey: ByteArray, psk: ByteArray?): String
}

private object JniCodecBridge : CodecBridge {
    override fun generatePrivateKey(): ByteArray = NativeBridge.generatePrivateKey()

    override fun publicKeyOf(privateKey: ByteArray): String = NativeBridge.publicKeyOf(privateKey)

    override fun parseProfile(toml: String): Array<Any?> = NativeBridge.parseProfile(toml)

    override fun toToml(profileJson: String, privateKey: ByteArray, psk: ByteArray?): String =
        NativeBridge.toToml(profileJson, privateKey, psk)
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
