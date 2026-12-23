package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.ui.UpdateInfo
import io.github.asofwar.protocolalpha.ui.UpdatePhase
import io.github.asofwar.protocolalpha.ui.UpdateProblem
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.net.URI
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceUpdaterTest {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val pages = mutableListOf<URI>()

    @AfterTest
    fun tearDown() {
        scope.cancel()
    }

    /** `UpdateStatus` as the service writes it, with [changes]. */
    private fun status(vararg changes: Pair<String, Any?>): JsonObject {
        val plain = """
            {"installed":"0.1.1","available":null,"automatic":true,"can_install":true,"ready":false,
             "phase":"idle","progress":null,"checked_ms":null,"problem":null}
        """
        return JsonObject(
            Json.parseToJsonElement(plain).jsonObject + changes.associate { (key, value) ->
                key to when (value) {
                    is Boolean -> JsonPrimitive(value)
                    is Number -> JsonPrimitive(value)
                    else -> JsonPrimitive(value as String?)
                }
            },
        )
    }

    private fun updater(fake: FakeService): ServiceUpdater {
        val client = ServiceClient(fake, scope) { Backoff(first = 10, max = 40) }
        runBlocking { withTimeout(5_000) { client.status.first { it is ServiceStatus.Connected } } }
        return ServiceUpdater(client.control, client.data, scope) { pages += it }
    }

    private fun ServiceUpdater.await(want: (UpdateInfo?) -> Boolean): UpdateInfo? =
        runBlocking { withTimeout(5_000) { info.first(want) } }

    @Test
    fun theStatusComesWithTheSubscriptionAndWithEvents() {
        val fake = FakeService()
        fake.update = status("available" to "0.2.0", "checked_ms" to 1_766_500_000_000)
        val updater = updater(fake)
        assertEquals(
            UpdateInfo(installed = "0.1.1", available = "0.2.0", checkedMs = 1_766_500_000_000),
            updater.await { it != null },
        )
        fake.pushUpdate(status("available" to "0.2.0", "phase" to "downloading", "progress" to 42))
        val downloading = updater.await { it?.phase == UpdatePhase.DOWNLOADING }
        assertEquals(42, downloading?.progress)
        fake.pushUpdate(status("available" to "0.2.0", "problem" to "app_open", "can_install" to false, "automatic" to false))
        val failed = updater.await { it?.problem != null }
        assertEquals(UpdateProblem.APP_OPEN, failed?.problem)
        assertEquals(UpdatePhase.IDLE, failed?.phase)
        assertFalse(failed!!.canInstall)
        assertFalse(failed.automatic)
    }

    @Test
    fun aServiceWithoutUpdatesSaysNothing() {
        val fake = FakeService()
        fake.update = status()
        val updater = updater(fake)
        updater.await { it != null }
        // Replaced by an older one.
        fake.update = null
        fake.dropAll()
        assertNull(updater.await { it == null })
    }

    @Test
    fun wishesGoToTheService() = runBlocking {
        val fake = FakeService(handler = { Reply.Ok(buildJsonObject { put("update", status()) }) })
        val updater = updater(fake)
        updater.check()
        updater.install()
        updater.setAutomatic(false)
        val calls = fake.seen.filter { it.method.startsWith("update_") }
        assertEquals(listOf("update_check", "update_install", "update_set_automatic"), calls.map { it.method })
        assertEquals(listOf(null, null, buildJsonObject { put("automatic", false) }), calls.map { it.params })
    }

    @Test
    fun anErrorOfTheServiceReachesTheCaller() {
        val updater = updater(FakeService())
        assertFailsWith<ServiceCallException> { runBlocking { updater.install() } }
    }

    @Test
    fun theAppClosesOnlyForTheInstaller() = runBlocking {
        val fake = FakeService()
        fake.update = status("available" to "0.2.0")
        val updater = updater(fake)
        val closing = async(Dispatchers.IO) { updater.awaitInstallation() }
        // The new service says so after an installation; the app may stay.
        fake.pushUpdate(status("phase" to "finishing"))
        updater.await { it?.phase == UpdatePhase.FINISHING }
        assertFalse(closing.isCompleted)
        fake.pushUpdate(status("available" to "0.2.0", "phase" to "installing"))
        withTimeout(5_000) { closing.await() }
    }

    @Test
    fun whatANewerServiceSaysDoesNotConfuseTheApp() {
        val odd = ServiceUpdater.infoOf(status("phase" to "verifying", "problem" to "solar_flare", "progress" to 250))
        assertEquals(UpdatePhase.IDLE, odd?.phase)
        assertEquals(UpdateProblem.OTHER, odd?.problem)
        assertEquals(100, odd?.progress)
        assertNull(ServiceUpdater.infoOf(buildJsonObject { put("installed", 1) }))
    }

    @Test
    fun aVersionThatNeedsNewServersIsMarked() {
        assertTrue(ServiceUpdater.infoOf(status("available" to "0.2.0", "servers_first" to true))!!.serversFirst)
        assertFalse(ServiceUpdater.infoOf(status("available" to "0.2.0", "servers_first" to false))!!.serversFirst)
        // A service from before this field.
        assertFalse(ServiceUpdater.infoOf(status("available" to "0.2.0"))!!.serversFirst)
        assertFalse(ServiceUpdater.infoOf(status("available" to "0.2.0", "servers_first" to "yes"))!!.serversFirst)
    }

    @Test
    fun anAppOlderThanItsServiceIsToldSoWhereTheyAreUpdatedApart() {
        fun offered(app: String, vararg changes: Pair<String, Any?>) =
            ServiceUpdater.infoOf(status("installed" to "0.10.0", *changes), app)?.available
        assertEquals("0.10.0", offered("0.9.3", "can_install" to false))
        assertEquals("0.11.0", offered("0.9.3", "can_install" to false, "available" to "0.11.0"))
        assertNull(offered("0.10.0", "can_install" to false))
        assertNull(offered("0.10.1", "can_install" to false))
        assertNull(offered("unknown", "can_install" to false))
        // There the installer of the service replaces both.
        assertNull(offered("0.9.3"))
    }

    @Test
    fun everyCodeOfTheServiceIsKnown() {
        val source = generateSequence(java.io.File("").absoluteFile) { it.parentFile }
            .map { it.resolve("crates/alpha-cli/src/service/protocol.rs") }
            .first { it.isFile }.readText()
        fun variants(name: String): List<String> =
            source.substringAfter("pub enum $name {").substringBefore("\n}")
                .lines().map { it.trim() }.filter { it.matches(Regex("[A-Z][A-Za-z]*,")) }
                .map { it.dropLast(1).replace(Regex("(?<=[a-z])([A-Z])"), "_$1").uppercase() }
        assertEquals(variants("UpdatePhase"), UpdatePhase.entries.map { it.name })
        assertEquals(variants("UpdateProblem"), (UpdateProblem.entries - UpdateProblem.OTHER).map { it.name })
    }

    @Test
    fun thePageIsTheOneOfTheRelease() {
        val fake = FakeService()
        fake.update = status("available" to "0.2.0", "can_install" to false)
        val updater = updater(fake)
        updater.await { it != null }
        runBlocking { updater.openPage() }
        val releases = "https://github.com/Asofwar/Protocol-alpha/releases"
        assertEquals(listOf(URI("$releases/tag/v0.2.0")), pages)
        assertEquals(URI(releases), ServiceUpdater.pageOf(null))
        assertEquals(URI(releases), ServiceUpdater.pageOf("0.2.0/../../../evil"))
        assertTrue(pages.all { it.scheme == "https" })
    }
}
