package io.github.asofwar.protocolalpha.ui

import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalLevel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class JournalActionsTest {
    private val entries = listOf(JournalEntry(1, 1_000, 1_000, 1, JournalLevel.INFO, "Дом", "stopped", emptyMap()))
    private val platform = FakePlatform(FakePlatform.ANDROID)
    private val messages = mutableListOf<String>()

    private fun TestScope.controller(): AppController {
        val controller =
            AppController(this, InMemoryTunnelStore(), FakeBackend(), FakeCodec(), JsonSettingsStore(null), platform)
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) { controller.messages.toList(messages) }
        return controller
    }

    @Test
    fun theJournalIsCopiedAndSavedAsText() = runTest {
        val controller = controller()
        controller.copyJournal(entries)
        controller.saveJournal(entries)
        advanceUntilIdle()
        val (name, text) = assertNotNull(platform.savedFile)
        assertEquals("protocol-alpha-journal.txt", name)
        assertTrue("{stopped}" in text, text)
        assertEquals(text, platform.copied)
        assertEquals(listOf(Strings.COPIED, Strings.MSG_JOURNAL_SAVED), messages)
    }

    @Test
    fun negativeAFailureIsNotCalledSuccess() = runTest {
        val controller = controller()
        platform.clipboardBusy = true
        platform.diskFull = true
        controller.copyJournal(entries)
        controller.saveJournal(entries)
        advanceUntilIdle()
        assertNull(platform.copied)
        assertNull(platform.savedFile)
        assertEquals(listOf(Strings.MSG_FAILED, Strings.MSG_FAILED), messages)
    }

    @Test
    fun negativeAProfileThatCannotBeWrittenIsTold() = runTest {
        val controller = controller()
        val entry = assertNotNull(controller.importProfile(FakeCodec().sampleText(), "Дом"))
        platform.diskFull = true
        controller.exportTunnel(entry.id)
        advanceUntilIdle()
        assertNull(platform.savedFile)
        assertEquals(Strings.MSG_FAILED, messages.last())
    }
}
