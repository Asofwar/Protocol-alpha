package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.tunnel.AppUpdate
import io.github.asofwar.protocolalpha.tunnel.AppUpdateException
import io.github.asofwar.protocolalpha.tunnel.AppUpdateProblem
import io.github.asofwar.protocolalpha.tunnel.AppUpdates
import io.github.asofwar.protocolalpha.ui.UpdateInfo
import io.github.asofwar.protocolalpha.ui.UpdatePhase
import io.github.asofwar.protocolalpha.ui.UpdateProblem
import java.io.File
import java.io.IOException
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

private class FakeMemory : UpdateMemory {
    override var automatic = true
    override var checkedMs: Long? = null
    override var available: String? = null
    override var serversFirst = false
    override var stopped = 0
    override var failed: String? = null
    override var told: String? = null
}

private class FakeUpdates : AppUpdates {
    var newest: AppUpdate? = AppUpdate("0.2.0", automatic = true, size = 4)
    var problem: AppUpdateProblem? = null
    var downloadProblem: AppUpdateProblem? = null

    /** Runs in the middle of a download, which cannot be cancelled. */
    var onDownload: () -> Unit = {}
    var checks = 0
    var downloads = 0

    override fun newest(): AppUpdate? {
        checks++
        problem?.let { throw AppUpdateException(it) }
        return newest
    }

    override fun download(file: File): AppUpdate? {
        downloads++
        onDownload()
        (problem ?: downloadProblem)?.let { throw AppUpdateException(it) }
        if (newest != null) file.writeText("apk!")
        return newest
    }
}

private class FakeInstaller : AppInstaller {
    override var isSilent = true
    var result = InstallResult.CANCELLED
    var wait: CompletableDeferred<Unit>? = null

    /** Contents of each APK, and whether the user could be asked. */
    val installed = mutableListOf<Pair<String, Boolean>>()

    override suspend fun install(apk: File, mayAsk: Boolean): InstallResult {
        installed += apk.readText() to mayAsk
        wait?.await()
        return result
    }
}

class AppUpdaterTest {
    private val file: File = File.createTempFile("alpha-update", ".apk").also { it.delete() }
    private val memory = FakeMemory()
    private val updates = FakeUpdates()
    private val installer = FakeInstaller()
    private val schedule = mutableListOf<Boolean>()
    private var clock = 1_000_000_000L

    // Quiet: the moment to install something without asking.
    private var around = Surroundings(tunnelActive = false, appVisible = false, metered = false)

    private fun TestScope.updater() = AppUpdater(
        installed = "0.1.1",
        updates = updates,
        installer = installer,
        memory = memory,
        file = file,
        browse = {},
        onAutomatic = { schedule += it },
        now = { clock },
        io = StandardTestDispatcher(testScheduler),
    )

    private val AppUpdater.now: UpdateInfo get() = checkNotNull(info.value)

    @AfterTest
    fun nothingIsLeftBehind() {
        assertFalse(file.exists())
    }

    @Test
    fun aCheckFindsTheNewVersionAndRemembersIt() = runTest {
        val updater = updater()
        assertNull(updater.now.available)
        updater.check()
        assertEquals(UpdateInfo("0.1.1", available = "0.2.0", checkedMs = clock, reopens = false), updater.now)
        // The next process knows it before it asks.
        assertEquals("0.2.0", updater().now.available)

        updates.newest = null
        updater.check()
        assertNull(updater.now.available)
        assertNull(memory.available)
    }

    @Test
    fun aVersionThatNeedsNewServersIsMarked() = runTest {
        updates.newest = AppUpdate("0.2.0", automatic = false, size = 4)
        val updater = updater()
        updater.check()
        assertTrue(updater.now.serversFirst)
        assertTrue(updater().now.serversFirst, "the next process warns before it asks")
        updates.newest = AppUpdate("0.2.0", automatic = true, size = 4)
        updater.check()
        assertFalse(updater.now.serversFirst)
        assertFalse(updater().now.serversFirst)
    }

    @Test
    fun aFailedCheckKeepsWhatIsKnown() = runTest {
        val updater = updater()
        updater.check()
        val before = updater.now
        clock += 5
        for ((problem, shown) in listOf(
            AppUpdateProblem.NETWORK to UpdateProblem.NETWORK,
            AppUpdateProblem.MISSING to UpdateProblem.MISSING,
            AppUpdateProblem.REFUSED to UpdateProblem.REFUSED,
            AppUpdateProblem.DISK to UpdateProblem.DISK,
            AppUpdateProblem.OTHER to UpdateProblem.OTHER,
        )) {
            updates.problem = problem
            updater.check()
            assertEquals(before.copy(problem = shown), updater.now)
        }
        updates.problem = null
        updater.check()
        assertNull(updater.now.problem)
    }

    @Test
    fun theButtonInstallsAlsoWhatIsNotAutomatic() = runTest {
        updates.newest = AppUpdate("0.2.0", automatic = false, size = 4)
        memory.failed = "0.2.0"
        installer.isSilent = false
        installer.wait = CompletableDeferred()
        val updater = updater()
        val press = launch { updater.install() }
        testScheduler.advanceUntilIdle()
        assertEquals(UpdatePhase.INSTALLING, updater.now.phase)
        assertEquals(listOf("apk!" to true), installer.installed)
        // A second press in the meantime does nothing.
        updater.install()
        updater.check()
        assertEquals(1, updates.checks)
        assertEquals(1, updates.downloads)

        installer.wait?.complete(Unit)
        press.join()
        assertTrue(updater.now.isIdle)
        assertNull(updater.now.problem, "the user said no, that is not a failure")
    }

    @Test
    fun theButtonSaysWhyItDidNotWork() = runTest {
        val updater = updater()
        updates.problem = AppUpdateProblem.NETWORK
        updater.install()
        assertEquals(UpdateProblem.NETWORK, updater.now.problem)
        updates.problem = null

        installer.result = InstallResult.NO_SPACE
        updater.install()
        assertEquals(UpdateProblem.DISK, updater.now.problem)
        assertNull(memory.failed, "room can be made")

        installer.result = InstallResult.FAILED
        updater.install()
        assertEquals(UpdateProblem.INSTALL, updater.now.problem)
        assertEquals("0.2.0", memory.failed)
        assertEquals("0.2.0", updater.now.available)
    }

    @Test
    fun aFailureAfterTheDialogIsShownToo() = runTest {
        val updater = updater()
        installer.result = InstallResult.ASKED
        updater.install()
        assertTrue(updater.now.isIdle)
        updater.onLateFailure(InstallResult.CANCELLED)
        assertNull(updater.now.problem)
        updater.onLateFailure(InstallResult.FAILED)
        assertEquals(UpdateProblem.INSTALL, updater.now.problem)
        assertEquals("0.2.0", memory.failed)
    }

    @Test
    fun aVersionTakenBackIsNotInstalled() = runTest {
        val updater = updater()
        updater.check()
        updates.newest = null
        updater.install()
        assertEquals(emptyList(), installer.installed)
        assertNull(updater.now.available)
    }

    @Test
    fun inTheBackgroundItInstallsOnlyWhenThatDisturbsNobody() = runTest {
        updater().runInBackground { around }
        assertEquals(listOf("apk!" to false), installer.installed)
        installer.installed.clear()
        memory.failed = null

        val quiet = around
        for (busy in listOf(quiet.copy(tunnelActive = true), quiet.copy(metered = true), quiet.copy(appVisible = true))) {
            memory.told = null
            val told = updater().runInBackground { busy }
            assertEquals(if (busy.appVisible) null else "0.2.0", told, "$busy")
        }
        // The tunnel came up during the download.
        var looks = 0
        assertNull(updater().runInBackground { quiet.copy(tunnelActive = looks++ > 0) })
        assertEquals(2, looks)
        assertEquals(emptyList(), installer.installed)
    }

    @Test
    fun theUserHearsOnceAboutAVersionThatNeedsThem() = runTest {
        updates.newest = AppUpdate("0.2.0", automatic = false, size = 4)
        assertEquals("0.2.0", updater().runInBackground { around })
        assertNull(updater().runInBackground { around })
        updates.newest = AppUpdate("0.3.0", automatic = true, size = 4)
        installer.isSilent = false
        assertEquals("0.3.0", updater().runInBackground { around })
        assertEquals(0, updates.downloads)
    }

    @Test
    fun aFailedVersionIsNotTriedAgainByItself() = runTest {
        // Play Protect says no with the status of a user who does.
        for (result in listOf(InstallResult.FAILED, InstallResult.CANCELLED)) {
            memory.failed = null
            memory.told = null
            updates.downloads = 0
            installer.result = result
            assertEquals("0.2.0", updater().runInBackground { around }, "$result: the user has to look")
            assertNull(updater().runInBackground { around })
            assertEquals(1, updates.downloads, "$result")
        }
        updates.newest = AppUpdate("0.2.1", automatic = true, size = 4)
        updater().runInBackground { around }
        assertEquals(2, updates.downloads)
    }

    @Test
    fun androidMayWantTheUserAfterAll() = runTest {
        installer.result = InstallResult.ASKED
        assertEquals("0.2.0", updater().runInBackground { around })
        assertNull(updater().runInBackground { around })
        assertEquals(1, updates.downloads, "no download twice a day for nothing")
    }

    @Test
    fun withoutRoomTheUserHearsOfItInsteadOfADownloadTwiceADay() = runTest {
        installer.result = InstallResult.NO_SPACE
        val updater = updater()
        assertEquals("0.2.0", updater.runInBackground { around })
        assertEquals(UpdateProblem.DISK, updater.now.problem)
        assertNull(updater().runInBackground { around })
        assertEquals(1, updates.downloads)
    }

    @Test
    fun withoutRoomForTheDownloadTheUserHearsOfItToo() = runTest {
        updates.downloadProblem = AppUpdateProblem.DISK
        val updater = updater()
        assertEquals("0.2.0", updater.runInBackground { around })
        assertEquals(UpdateProblem.DISK, updater.now.problem)
        assertTrue(updater.now.isIdle)
        assertNull(updater().runInBackground { around })
        assertEquals(1, updates.downloads)
        // A lost connection comes back by itself.
        updates.newest = AppUpdate("0.3.0", automatic = true, size = 4)
        updates.downloadProblem = AppUpdateProblem.NETWORK
        repeat(2) { assertNull(updater().runInBackground { around }) }
        assertEquals(3, updates.downloads)
    }

    @Test
    fun workThatAndroidStopsIsNoFailureUntilItHappensAgainAndAgain() = runTest {
        installer.wait = CompletableDeferred()
        suspend fun stopped() {
            val updater = updater()
            val job = launch { updater.runInBackground { around } }
            testScheduler.advanceUntilIdle()
            assertEquals(UpdatePhase.INSTALLING, updater.now.phase)
            job.cancelAndJoin()
            assertTrue(updater.now.isIdle)
            assertNull(updater.now.problem)
        }
        repeat(2) { stopped() }
        // A newer version starts anew.
        updates.newest = AppUpdate("0.3.0", automatic = true, size = 4)
        repeat(3) { stopped() }
        assertEquals(5, updates.downloads)
        assertEquals("0.3.0", updater().runInBackground { around }, "the user has better chances")
        assertNull(updater().runInBackground { around })
        assertEquals(5, updates.downloads)
    }

    @Test
    fun aDownloadThatAndroidStopsCountsHoweverItEnds() = runTest {
        // The connection is gone, so the download fails after the job is stopped.
        updates.downloadProblem = AppUpdateProblem.NETWORK
        repeat(3) {
            val updater = updater()
            val job = launch { updater.runInBackground { around } }
            updates.onDownload = { job.cancel() }
            job.join()
            assertTrue(updater.now.isIdle)
        }
        assertEquals(3, updates.downloads)
        updates.onDownload = {}
        assertEquals("0.2.0", updater().runInBackground { around })
        assertEquals(3, updates.downloads)
    }

    @Test
    fun aProcessThatDiesInTheMiddleCountsToo() = runTest {
        var deaths = 0
        updates.onDownload = {
            deaths++
            throw Error("the process is gone")
        }
        repeat(3) { assertFailsWith<Error> { updater().runInBackground { around } } }
        assertEquals(3, deaths)
        updates.onDownload = {}
        assertEquals("0.2.0", updater().runInBackground { around })
        assertEquals(3, updates.downloads)
    }

    @Test
    fun anExceptionOfAndroidSaysHowItWent() = runTest {
        assertEquals(InstallResult.NO_SPACE, outcomeOf { throw IOException("no room") })
        assertEquals(InstallResult.FAILED, outcomeOf { throw SecurityException("not allowed") })
        assertEquals(InstallResult.FAILED, outcomeOf { throw IllegalStateException("session ended") })
        assertEquals(InstallResult.ASKED, outcomeOf { InstallResult.ASKED })
        // Not a refusal, although it is an IllegalStateException too.
        assertFailsWith<CancellationException> { outcomeOf { throw CancellationException("stopped") } }
    }

    @Test
    fun aDialogWaitsForTheScreen() = runTest {
        var opened = 0
        val visibility = Visibility { opened++ }
        var shown = false
        launch {
            visibility.awaitVisible()
            shown = true
        }
        testScheduler.advanceUntilIdle()
        assertFalse(shown || visibility.isVisible)
        visibility.onStarted()
        testScheduler.advanceUntilIdle()
        assertTrue(shown && visibility.isVisible)
        // From one screen of the app to the next.
        visibility.onStarted()
        visibility.onStopped()
        assertTrue(visibility.isVisible)
        assertEquals(1, opened)
        visibility.onStopped()
        assertFalse(visibility.isVisible)
    }

    @Test
    fun withTheSettingOffNothingHappensByItself() = runTest {
        val updater = updater()
        updater.setAutomatic(false)
        assertFalse(updater.now.automatic)
        assertFalse(memory.automatic)
        assertEquals(listOf(false), schedule)
        assertNull(updater.runInBackground { around })
        updater.onVisible()
        assertEquals(0, updates.checks)
        updater.check()
        assertEquals(1, updates.checks)
    }

    @Test
    fun theAppLooksWhenItIsOpenedButNotEachTime() = runTest {
        val updater = updater()
        updater.onVisible()
        updater.onVisible()
        assertEquals(1, updates.checks)
        clock += 7 * 60 * 60 * 1000L
        updater.onVisible()
        assertEquals(2, updates.checks)
        clock -= 24 * 60 * 60 * 1000L
        updater.onVisible()
        assertEquals(3, updates.checks, "the clock was set back")
    }
}
