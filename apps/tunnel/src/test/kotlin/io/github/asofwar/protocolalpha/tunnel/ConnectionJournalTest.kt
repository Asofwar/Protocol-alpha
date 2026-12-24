package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.JournalException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** Unit tests have no `libalpha_android.so`: the journal is out of reach, as in an app without it. */
class ConnectionJournalTest {
    @Test
    fun negativeWithoutTheLibraryNothingIsNotedAndNothingFails() {
        ConnectionJournal.started("Дом", bySystem = true)
        ConnectionJournal.failed(null, "нет профиля")
        ConnectionJournal.stopped("Дом")
        ConnectionJournal.clear()
        val problem = assertFailsWith<JournalException> { ConnectionJournal.read(0, "Не удалось прочитать") }
        assertEquals("Не удалось прочитать", problem.message)
    }
}
