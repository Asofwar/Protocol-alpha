package io.github.asofwar.protocolalpha.desktop

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.ConcurrentHashMap
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** The store of the service in a map: the three `store_*` calls. */
class FakeStore {
    val blobs = ConcurrentHashMap<String, ByteArray>()
    private val idPattern = Regex("[A-Za-z0-9_-]{1,64}")

    fun handle(seen: Seen): Reply? {
        val id = seen.params?.get("id")?.jsonPrimitive?.content
        if (seen.method.startsWith("store_") && (id == null || !idPattern.matches(id))) return Reply.Err("bad profile id")
        return when (seen.method) {
            "store_get" -> blobs[id]?.let { Reply.Ok(buildJsonObject { put("data_b64", b64(it)) }) }
                ?: Reply.Err(ServiceProtocol.NO_SUCH_PROFILE)
            "store_put" -> {
                blobs[id!!] = seen.params.secret("data_b64")!!
                Reply.Ok(JsonObject(emptyMap()))
            }
            "store_delete" -> if (blobs.remove(id) != null) Reply.Ok(JsonObject(emptyMap())) else Reply.Err(ServiceProtocol.NO_SUCH_PROFILE)
            else -> null
        }
    }
}

class StorageTest {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @AfterTest
    fun tearDown() {
        scope.cancel()
    }

    @Test
    fun storeIdsOfTheTunnelStoreNames() {
        val id = "0123456789abcdef01234567"
        val names = listOf("tunnels.json", "tunnels.json.broken", "$id.profile", "$id.profile.broken", "a-b_c.d", "..", "_-.")
        val ids = names.map(StoreIds::encode)
        assertEquals(listOf("tunnels-json", "tunnels-json-broken", "$id-profile", "$id-profile-broken"), ids.take(4))
        for ((name, encoded) in names.zip(ids)) {
            assertTrue(Regex("[A-Za-z0-9_-]{1,64}").matches(encoded), encoded)
            assertEquals(name, StoreIds.decode(encoded))
        }
        assertEquals(names.size, ids.toSet().size, "no two names share an id")
    }

    @Test
    fun negativeStoreIdsRefuseWhatTheyCannotHold() {
        for (name in listOf("", "a/b", "a\\b", "tunnels json", "ключ", "x".repeat(StoreIds.MAX_LEN + 1), "_".repeat(33))) {
            assertFailsWith<IllegalArgumentException>(name) { StoreIds.encode(name) }
        }
        for (id in listOf("", "a.b", "a_", "a_b", "a/b", "x".repeat(StoreIds.MAX_LEN + 1))) {
            assertNull(StoreIds.decode(id), id)
        }
    }

    @Test
    fun serviceBlobStorageRoundTrip() {
        val store = FakeStore()
        val fake = FakeService(handler = { store.handle(it) ?: Reply.Err("unknown method") })
        val connection = connected(fake)
        val storage = ServiceBlobStorage(connection)
        assertNull(storage.read("tunnels.json"))
        storage.write("tunnels.json", "[]".encodeToByteArray())
        assertContentEquals("[]".encodeToByteArray(), store.blobs["tunnels-json"])
        assertContentEquals("[]".encodeToByteArray(), storage.read("tunnels.json"))
        storage.delete("tunnels.json")
        storage.delete("tunnels.json")
        assertTrue(store.blobs.isEmpty())
        assertFailsWith<IOException> { storage.write("big", ByteArray(ServiceProtocol.MAX_PROFILE_LEN + 1)) }
    }

    @Test
    fun negativeUnreachableStoreIsAnErrorNotEmpty() {
        val fake = FakeService(handler = { Reply.Err("profile store: permission denied") })
        val storage = ServiceBlobStorage(connected(fake))
        assertFailsWith<ServiceCallException> { storage.read("tunnels.json") }
        fake.refuse = Unavailability.NOT_RUNNING
        fake.dropAll()
        eventually { runCatching { storage.read("tunnels.json") }.exceptionOrNull() is ServiceUnavailableException }
    }

    @Test
    fun passThroughCipherKeepsTheSameArray() {
        val plain = byteArrayOf(1, 2, 3)
        assertSame(plain, PassThroughSecretCipher.encrypt(plain))
        assertSame(plain, PassThroughSecretCipher.decrypt(plain))
    }

    @Test
    fun localBlobStorageWritesPrivateFiles() {
        val dir = Files.createTempDirectory("alpha-settings").resolve("nested")
        try {
            val storage = LocalBlobStorage(dir)
            assertNull(storage.read("settings.json"))
            storage.write("settings.json", "{\"a\":1}".encodeToByteArray())
            storage.write("settings.json", "{\"a\":2}".encodeToByteArray())
            assertContentEquals("{\"a\":2}".encodeToByteArray(), storage.read("settings.json"))
            if (dir.fileSystem.supportedFileAttributeViews().contains("posix")) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(dir.resolve("settings.json"))))
            }
            assertEquals(listOf("settings.json"), Files.list(dir).use { s -> s.map { it.fileName.toString() }.toList() })
            storage.delete("settings.json")
            assertNull(storage.read("settings.json"))
            for (bad in listOf("../x", ".hidden", "a/b", "x.tmp", "")) {
                assertFailsWith<IllegalArgumentException>(bad) { storage.write(bad, ByteArray(0)) }
            }
        } finally {
            dir.parent.toFile().deleteRecursively()
        }
    }

    @Test
    fun exportedProfilesArePrivateAndImportsAreCapped() {
        val dir = Files.createTempDirectory("alpha-export")
        try {
            val file = dir.resolve("home.toml")
            ProfileFiles.write(file, "private_key = \"test vector only\"\n")
            assertEquals("private_key = \"test vector only\"\n", ProfileFiles.read(file).text)
            assertEquals("home.toml", ProfileFiles.read(file).name)
            if (dir.fileSystem.supportedFileAttributeViews().contains("posix")) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)))
            }
            assertEquals(listOf("home.toml"), Files.list(dir).use { s -> s.map { it.fileName.toString() }.toList() })
            val big = dir.resolve("big.toml")
            Files.write(big, ByteArray(10 * ServiceProtocol.MAX_PROFILE_LEN) { 'x'.code.toByte() })
            assertEquals(ServiceProtocol.MAX_PROFILE_LEN + 1, ProfileFiles.read(big).text.length, "read no further than needed")
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun configDirPerOs() {
        // A drive-relative path such as /xdg isn't absolute on Windows.
        val xdg = Path.of("xdg").toAbsolutePath()
        val env = mapOf("APPDATA" to "C:\\Users\\a\\AppData\\Roaming", "XDG_CONFIG_HOME" to xdg.toString())
        assertEquals(
            Path.of("C:\\Users\\a\\AppData\\Roaming", "ProtocolAlpha"),
            ConfigDir.forThisOs("Windows 11", env::get, "/home/a"),
        )
        assertEquals(
            Path.of("/Users/a", "Library", "Application Support", "ProtocolAlpha"),
            ConfigDir.forThisOs("Mac OS X", env::get, "/Users/a"),
        )
        assertEquals(xdg.resolve("protocol-alpha"), ConfigDir.forThisOs("Linux", env::get, "/home/a"))
        // A relative XDG_CONFIG_HOME is ignored, as the XDG spec says.
        assertEquals(
            Path.of("/home/a", ".config", "protocol-alpha"),
            ConfigDir.forThisOs("Linux", mapOf("XDG_CONFIG_HOME" to "rel")::get, "/home/a"),
        )
    }

    private fun connected(fake: FakeService): ServiceConnection {
        val connection = ServiceConnection(fake, scope, backoff = Backoff(10, 40), callTimeoutMillis = 5_000)
        runBlocking { withTimeout(5_000) { connection.status.first { it is ServiceStatus.Connected } } }
        return connection
    }
}
