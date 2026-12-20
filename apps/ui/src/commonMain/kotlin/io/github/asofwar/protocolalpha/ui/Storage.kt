package io.github.asofwar.protocolalpha.ui

import io.github.asofwar.protocolalpha.tunnel.api.ProfileCodec
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlin.random.Random

/** Why a store refused a change. */
sealed class StoreError(message: String) : Exception(message) {
    /** Another tunnel already has this name. */
    class DuplicateName(val name: String) : StoreError("duplicate tunnel name")

    /** No tunnel with this id. */
    class NotFound(val id: String) : StoreError("no such tunnel")
}

/**
 * Stored tunnels. Keys stay encrypted at rest (Android Keystore on Android, the
 * service's protected directory on desktop); the list holds only [TunnelEntry].
 *
 * Ownership of keys: [create] and [update] copy what they need, so the caller
 * wipes its profile afterwards; [load] returns a fresh profile that the caller
 * must [TunnelProfile.wipe] when done.
 */
interface TunnelStore {
    /** Tunnels in the user's order. */
    val tunnels: StateFlow<List<TunnelEntry>>

    /** Decrypts the full profile of tunnel [id]. */
    suspend fun load(id: String): TunnelProfile

    /** Adds a tunnel at the end of the list; throws [StoreError.DuplicateName]. */
    suspend fun create(profile: TunnelProfile): TunnelEntry

    /** Replaces the profile of [id] (renames included). */
    suspend fun update(id: String, profile: TunnelProfile): TunnelEntry

    /** Removes tunnel [id] and its keys. */
    suspend fun delete(id: String)

    /** Sets the Wi-Fi entries mapped to tunnel [id] for auto-tunneling. */
    suspend fun setWifiEntries(id: String, entries: List<String>)
}

/** Suffix of the copy a store keeps of a file it could not read. */
internal const val BROKEN_SUFFIX = ".broken"

/** Random tunnel id: not a secret, only unique. */
internal fun newTunnelId(): String =
    Random.nextBytes(12).joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

/** Keeps tunnels in memory; for tests, previews and screenshots. */
class InMemoryTunnelStore : TunnelStore {
    private val lock = Mutex()
    private val profiles = LinkedHashMap<String, TunnelProfile>()
    private val entries = MutableStateFlow<List<TunnelEntry>>(emptyList())

    override val tunnels: StateFlow<List<TunnelEntry>> = entries.asStateFlow()

    override suspend fun load(id: String): TunnelProfile = lock.withLock {
        (profiles[id] ?: throw StoreError.NotFound(id)).copy()
    }

    override suspend fun create(profile: TunnelProfile): TunnelEntry = lock.withLock {
        checkName(profile.name, exceptId = null)
        val entry = TunnelEntry(newTunnelId(), profile.name, TunnelEntry.serverOf(profile))
        profiles[entry.id] = profile.copy()
        entries.value = entries.value + entry
        entry
    }

    override suspend fun update(id: String, profile: TunnelProfile): TunnelEntry = lock.withLock {
        val old = entries.value.firstOrNull { it.id == id } ?: throw StoreError.NotFound(id)
        checkName(profile.name, exceptId = id)
        profiles.put(id, profile.copy())?.wipe()
        val entry = old.copy(name = profile.name, server = TunnelEntry.serverOf(profile))
        entries.value = entries.value.map { if (it.id == id) entry else it }
        entry
    }

    override suspend fun delete(id: String): Unit = lock.withLock {
        profiles.remove(id)?.wipe()
        entries.value = entries.value.filterNot { it.id == id }
    }

    override suspend fun setWifiEntries(id: String, entries: List<String>): Unit = lock.withLock {
        if (this.entries.value.none { it.id == id }) throw StoreError.NotFound(id)
        this.entries.value = this.entries.value.map { if (it.id == id) it.copy(wifiEntries = entries) else it }
    }

    private fun checkName(name: String, exceptId: String?) {
        if (entries.value.any { it.name == name && it.id != exceptId }) throw StoreError.DuplicateName(name)
    }
}

/** Encrypts small secrets at rest; on Android backed by a Keystore AES-GCM key. */
interface SecretCipher {
    /** Encrypts [plain]; the caller wipes [plain] afterwards. */
    fun encrypt(plain: ByteArray): ByteArray

    /** Decrypts what [encrypt] produced; throws on a damaged or foreign blob. */
    fun decrypt(sealed: ByteArray): ByteArray
}

/** A flat directory of small files private to the app. */
interface BlobStorage {
    /** Contents of [name], or null when missing. */
    fun read(name: String): ByteArray?

    /** Replaces [name] atomically (write a temporary file, then rename). */
    fun write(name: String, bytes: ByteArray)

    /** Removes [name] if present. */
    fun delete(name: String)
}

/**
 * Tunnel store on top of [BlobStorage]: `tunnels.json` keeps the entries in order,
 * `<id>.profile` keeps each profile as TOML (keys inside) sealed by [cipher].
 * The TOML is written and read by [codec], so the rules match `alpha check-config`.
 */
class FileTunnelStore(
    private val storage: BlobStorage,
    private val cipher: SecretCipher,
    private val codec: ProfileCodec,
) : TunnelStore {
    private val lock = Mutex()
    private val json = Json { ignoreUnknownKeys = true }
    private val entries = MutableStateFlow(readIndex())

    override val tunnels: StateFlow<List<TunnelEntry>> = entries.asStateFlow()

    private fun readIndex(): List<TunnelEntry> {
        val bytes = storage.read(INDEX) ?: return emptyList()
        return runCatching { json.decodeFromString(ListSerializer(TunnelEntry.serializer()), bytes.decodeToString()) }
            .getOrElse {
                // The next write replaces the index; keep the damaged one for recovery.
                storage.write(INDEX + BROKEN_SUFFIX, bytes)
                emptyList()
            }
    }

    private fun writeIndex(list: List<TunnelEntry>) {
        storage.write(INDEX, json.encodeToString(ListSerializer(TunnelEntry.serializer()), list).encodeToByteArray())
        entries.value = list
    }

    override suspend fun load(id: String): TunnelProfile = lock.withLock {
        val entry = entries.value.firstOrNull { it.id == id } ?: throw StoreError.NotFound(id)
        val sealed = storage.read(profileFile(id)) ?: throw StoreError.NotFound(id)
        val plain = cipher.decrypt(sealed)
        try {
            codec.parseProfile(entry.name, plain.decodeToString())
        } finally {
            plain.fill(0)
        }
    }

    override suspend fun create(profile: TunnelProfile): TunnelEntry = lock.withLock {
        checkName(profile.name, exceptId = null)
        val entry = TunnelEntry(newTunnelId(), profile.name, TunnelEntry.serverOf(profile))
        writeProfile(entry.id, profile)
        writeIndex(entries.value + entry)
        entry
    }

    override suspend fun update(id: String, profile: TunnelProfile): TunnelEntry = lock.withLock {
        val old = entries.value.firstOrNull { it.id == id } ?: throw StoreError.NotFound(id)
        checkName(profile.name, exceptId = id)
        writeProfile(id, profile)
        val entry = old.copy(name = profile.name, server = TunnelEntry.serverOf(profile))
        writeIndex(entries.value.map { if (it.id == id) entry else it })
        entry
    }

    override suspend fun delete(id: String): Unit = lock.withLock {
        storage.delete(profileFile(id))
        writeIndex(entries.value.filterNot { it.id == id })
    }

    override suspend fun setWifiEntries(id: String, entries: List<String>): Unit = lock.withLock {
        if (this.entries.value.none { it.id == id }) throw StoreError.NotFound(id)
        writeIndex(this.entries.value.map { if (it.id == id) it.copy(wifiEntries = entries) else it })
    }

    private fun writeProfile(id: String, profile: TunnelProfile) {
        val plain = codec.toToml(profile).encodeToByteArray()
        try {
            storage.write(profileFile(id), cipher.encrypt(plain))
        } finally {
            plain.fill(0)
        }
    }

    private fun checkName(name: String, exceptId: String?) {
        if (entries.value.any { it.name == name && it.id != exceptId }) throw StoreError.DuplicateName(name)
    }

    private fun profileFile(id: String) = "$id.profile"

    private companion object {
        const val INDEX = "tunnels.json"
    }
}

/** App settings that survive restarts. */
interface SettingsStore {
    /** Current settings. */
    val settings: StateFlow<AppSettings>

    /** Applies [transform] and saves the result. */
    suspend fun update(transform: (AppSettings) -> AppSettings)
}

/** Settings kept as JSON in one file of [BlobStorage], or only in memory when null. */
class JsonSettingsStore(private val storage: BlobStorage?) : SettingsStore {
    private val lock = Mutex()
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val state = MutableStateFlow(read())

    override val settings: StateFlow<AppSettings> = state.asStateFlow()

    private fun read(): AppSettings {
        val bytes = storage?.read(FILE) ?: return AppSettings()
        return runCatching { json.decodeFromString(AppSettings.serializer(), bytes.decodeToString()) }
            .getOrElse {
                // The next change replaces the file; keep the damaged one for recovery.
                storage.write(FILE + BROKEN_SUFFIX, bytes)
                AppSettings()
            }
    }

    override suspend fun update(transform: (AppSettings) -> AppSettings): Unit = lock.withLock {
        val next = transform(state.value)
        storage?.write(FILE, json.encodeToString(AppSettings.serializer(), next).encodeToByteArray())
        state.value = next
    }

    private companion object {
        const val FILE = "settings.json"
    }
}
