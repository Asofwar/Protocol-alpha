package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.ui.BlobStorage
import io.github.asofwar.protocolalpha.ui.SecretCipher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.serialization.json.JsonPrimitive
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions

/**
 * [BlobStorage] in the profile store of the service (`store_get`, `store_put`,
 * `store_delete`): a directory that only root or SYSTEM can read
 * (docs/desktop-service.md). `FileTunnelStore` keeps its list and every
 * profile here, so the keys never touch a file of the user.
 *
 * File names become store ids through [StoreIds]. Calls block until the
 * service answers; an unreachable service throws [ServiceUnavailableException],
 * so a missing service is never mistaken for an empty store.
 */
class ServiceBlobStorage(private val connection: ServiceConnection) : BlobStorage {
    private val changeCount = MutableStateFlow(0)

    /** Another number after every write. */
    val changes: StateFlow<Int> = changeCount.asStateFlow()

    override fun read(name: String): ByteArray? {
        val answer = try {
            connection.callBlocking("store_get", mapOf("id" to JsonPrimitive(StoreIds.encode(name))))
        } catch (e: ServiceCallException) {
            if (e.message == ServiceProtocol.NO_SUCH_PROFILE) return null
            throw e
        }
        return answer.use { it.takeSecret("data_b64") ?: throw IOException("unexpected answer from the service") }
    }

    override fun write(name: String, bytes: ByteArray) {
        if (bytes.size > ServiceProtocol.MAX_PROFILE_LEN) throw IOException("too large for the service's store")
        connection.callBlocking(
            "store_put",
            params = mapOf("id" to JsonPrimitive(StoreIds.encode(name))),
            secrets = mapOf("data_b64" to bytes),
        ).close()
        changeCount.update { it + 1 }
    }

    override fun delete(name: String) {
        try {
            connection.callBlocking("store_delete", mapOf("id" to JsonPrimitive(StoreIds.encode(name)))).close()
        } catch (e: ServiceCallException) {
            if (e.message != ServiceProtocol.NO_SUCH_PROFILE) throw e
        }
    }
}

/**
 * Reversible mapping of the file names of `FileTunnelStore` (`tunnels.json`,
 * `<id>.profile`, `tunnels.json.broken`) to ids of the service's store, which
 * allows only `[A-Za-z0-9_-]{1,64}` (`crates/alpha-cli/src/service/store.rs`).
 * `_` escapes: `.` becomes `-`, `-` becomes `_-`, `_` becomes `__`; letters
 * and digits stay. So `tunnels.json` is `tunnels-json` and no two names share
 * an id.
 */
object StoreIds {
    /** Longest store id (`MAX_ID_LEN`). */
    const val MAX_LEN = 64

    /** The store id of [name]; throws [IllegalArgumentException] for a name it cannot hold. */
    fun encode(name: String): String {
        val out = StringBuilder(name.length + 4)
        for (c in name) {
            when {
                c.isAsciiLetterOrDigit() -> out.append(c)
                c == '.' -> out.append('-')
                c == '-' -> out.append("_-")
                c == '_' -> out.append("__")
                else -> throw IllegalArgumentException("unsupported character in a file name")
            }
        }
        require(out.isNotEmpty() && out.length <= MAX_LEN) { "file name too long for the service's store" }
        return out.toString()
    }

    /** The file name of store id [id], or null for an id [encode] never makes. */
    fun decode(id: String): String? {
        if (id.isEmpty() || id.length > MAX_LEN) return null
        val out = StringBuilder(id.length)
        var i = 0
        while (i < id.length) {
            val c = id[i]
            when {
                c.isAsciiLetterOrDigit() -> out.append(c)
                c == '-' -> out.append('.')
                c == '_' && i + 1 < id.length && (id[i + 1] == '-' || id[i + 1] == '_') -> {
                    out.append(id[i + 1])
                    i++
                }
                else -> return null
            }
            i++
        }
        return out.toString()
    }

    private fun Char.isAsciiLetterOrDigit() = this in 'a'..'z' || this in 'A'..'Z' || this in '0'..'9'
}

/**
 * A [SecretCipher] that stores profiles as they are. On a computer the
 * profiles live in the service's store, which only root or SYSTEM can read: that
 * directory is the protection at rest, as for `alpha up` and its key files.
 * Encrypting here would need a key the app keeps in a place the same user, and
 * so any program of that user, can read, which adds nothing. (On Android the
 * Keystore holds such a key outside the app's reach.)
 *
 * Both calls return their argument itself, not a copy, so the caller's wipe of
 * the plain text (`FileTunnelStore`) reaches every copy the app holds.
 */
object PassThroughSecretCipher : SecretCipher {
    override fun encrypt(plain: ByteArray): ByteArray = plain

    override fun decrypt(sealed: ByteArray): ByteArray = sealed
}

/**
 * [BlobStorage] in a directory of the user, for app settings without keys
 * (theme, auto-tunneling choices). Writes go to a temporary file that then
 * replaces the old one, so a crash leaves either the old or the new file.
 */
class LocalBlobStorage(private val dir: Path) : BlobStorage {
    override fun read(name: String): ByteArray? =
        try {
            Files.readAllBytes(dir.resolve(checked(name)))
        } catch (e: NoSuchFileException) {
            null
        }

    override fun write(name: String, bytes: ByteArray) {
        val file = dir.resolve(checked(name))
        Files.createDirectories(dir)
        val temp = dir.resolve("$name$TEMP_SUFFIX")
        Files.deleteIfExists(temp)
        createPrivate(temp)
        Files.write(temp, bytes, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
        try {
            Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (e: AtomicMoveNotSupportedException) {
            Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    override fun delete(name: String) {
        Files.deleteIfExists(dir.resolve(checked(name)))
    }

    /** Creates [file] readable by its owner only where the file system knows POSIX modes. */
    private fun createPrivate(file: Path) {
        try {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        } catch (e: UnsupportedOperationException) {
            Files.createFile(file)
        } catch (e: FileAlreadyExistsException) {
            throw IOException("temporary settings file appeared while writing")
        }
    }

    private companion object {
        const val TEMP_SUFFIX = ".tmp"

        /** Plain file names only: nothing can reach outside [dir]. */
        fun checked(name: String): String {
            require(name.isNotEmpty() && name.length <= 128) { "bad file name length" }
            require(name.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '.' || it == '_' || it == '-' }) {
                "bad character in a file name"
            }
            require(!name.startsWith('.')) { "file name starts with a dot" }
            require(!name.endsWith(TEMP_SUFFIX)) { "reserved file name suffix" }
            return name
        }
    }
}

/** Where the app keeps its own settings on this OS (no keys there). */
object ConfigDir {
    /** `%APPDATA%\ProtocolAlpha`, `~/Library/Application Support/ProtocolAlpha` or `$XDG_CONFIG_HOME/protocol-alpha`. */
    fun forThisOs(
        os: String = System.getProperty("os.name").orEmpty(),
        env: (String) -> String? = System::getenv,
        home: String = System.getProperty("user.home").orEmpty(),
    ): Path {
        val lower = os.lowercase()
        return when {
            lower.startsWith("windows") ->
                Path.of(env("APPDATA")?.takeIf { it.isNotBlank() } ?: Path.of(home, "AppData", "Roaming").toString(), "ProtocolAlpha")
            lower.startsWith("mac") -> Path.of(home, "Library", "Application Support", "ProtocolAlpha")
            else -> {
                val xdg = env("XDG_CONFIG_HOME")?.takeIf { it.isNotBlank() && Path.of(it).isAbsolute }
                Path.of(xdg ?: Path.of(home, ".config").toString(), "protocol-alpha")
            }
        }
    }
}
