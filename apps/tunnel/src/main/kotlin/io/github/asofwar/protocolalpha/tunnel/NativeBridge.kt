package io.github.asofwar.protocolalpha.tunnel

/**
 * The JNI functions of `libalpha_android.so` (`crates/alpha-android`,
 * `jni_api.rs`). Each is a static native method of this class, so its JNI
 * name is `Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_<name>`;
 * `consumer-rules.pro` keeps the names through R8.
 *
 * Keys cross as byte arrays: the Rust side copies them into buffers it wipes,
 * and the caller wipes every array it made for a call once the call returns
 * (CLAUDE.md §6.4). A rejected profile or key throws
 * [IllegalArgumentException] whose message names the field, never a secret;
 * a JNI failure or a panic throws [RuntimeException].
 */
internal object NativeBridge {
    init {
        System.loadLibrary("alpha_android")
    }

    /**
     * Loads the library now: throws [LinkageError] when it is missing, before
     * the caller hands anything (a TUN descriptor) to it.
     */
    fun ensureLoaded() {}

    /** A fresh X25519 private key from the system CSPRNG. */
    @JvmStatic
    external fun generatePrivateKey(): ByteArray

    /** Base64 public key of [privateKey] (32 bytes). */
    @JvmStatic
    external fun publicKeyOf(privateKey: ByteArray): String

    /** A fresh ML-KEM-768 private key, its 64-byte seed, from the system CSPRNG. */
    @JvmStatic
    external fun generatePqPrivateKey(): ByteArray

    /** Base64 ML-KEM-768 public key (1184 bytes) of the 64-byte seed [pqPrivateKey]. */
    @JvmStatic
    external fun pqPublicKeyOf(pqPrivateKey: ByteArray): String

    /**
     * Checks a profile in TOML and returns `[json: String, privateKey:
     * ByteArray, psk: ByteArray?, pqPrivateKey: ByteArray?]`; json is the
     * profile without keys ([ProfileJson]).
     */
    @JvmStatic
    external fun parseProfile(toml: String): Array<Any?>

    /** Writes the profile as TOML. The text holds the keys: treat it as a secret. */
    @JvmStatic
    external fun toToml(
        profileJson: String,
        privateKey: ByteArray,
        psk: ByteArray?,
        pqPrivateKey: ByteArray?,
    ): String

    /**
     * Starts a tunnel on the TUN descriptor [fd], which the Rust side owns from
     * this call on (pass `ParcelFileDescriptor.detachFd()`). Returns a handle
     * above zero. [name] is the profile's name for the connection journal.
     *
     * Throws `IllegalArgumentException` for a profile or key that is wrong and
     * [java.io.IOException] for a tunnel that could not be brought up, such as
     * when the name of the HTTPS server does not resolve.
     */
    @JvmStatic
    external fun startTunnel(
        fd: Int,
        name: String,
        profileJson: String,
        privateKey: ByteArray,
        psk: ByteArray?,
        pqPrivateKey: ByteArray?,
    ): Long

    /** Stops the tunnel and frees [handle]; blocks until it stopped, so never on the main thread. */
    @JvmStatic
    external fun stopTunnel(handle: Long)

    /** A manual, blocking in-tunnel request. Family is 4 or 6. */
    @JvmStatic
    external fun checkExit(handle: Long, family: Int): String?

    /** Counters as JSON ([StatsJson]), or `null` for an unknown handle. */
    @JvmStatic
    external fun tunnelStats(handle: Long): String?

    /**
     * Waits up to [timeoutMs] for the next event ([TunnelEvent]) and returns
     * it as JSON; `null` on timeout or for an unknown handle.
     */
    @JvmStatic
    external fun nextEvent(handle: Long, timeoutMs: Long): String?

    /** Asks for the newest version of the app ([AppUpdateJson]). Blocks, so never on the main thread. */
    @JvmStatic
    external fun checkUpdate(): String

    /**
     * Downloads the APK of the newest version to [path] and checks it
     * ([AppUpdateJson]). Blocks for as long as the download takes.
     */
    @JvmStatic
    external fun downloadUpdate(path: String): String

    /**
     * Opens the connection journal kept in the file [path]; only the first call
     * of the process counts. It and the functions below may touch the disk.
     */
    @JvmStatic
    external fun openJournal(path: String)

    /** Adds [event], a JSON object with a `code`, to the journal; nothing before [openJournal]. */
    @JvmStatic
    external fun noteJournal(tunnel: String?, event: String)

    /** The entries that changed after [after] as JSON; `null` before [openJournal]. */
    @JvmStatic
    external fun readJournal(after: Long): String?

    /** Forgets every entry of the journal. */
    @JvmStatic
    external fun clearJournal()
}
