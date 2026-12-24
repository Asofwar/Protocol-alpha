package io.github.asofwar.protocolalpha.tunnel.api

import kotlinx.coroutines.runBlocking
import java.time.ZoneId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class JournalTest {
    private fun entry(seq: Long, code: String = "connected", count: Long = 1) =
        JournalEntry(seq, 1_000 * seq, 1_000 * seq, count, JournalLevel.INFO, "home", code, emptyMap())

    /** Answers with [pages] in turn, then with the last one again. */
    private class Pages(vararg pages: JournalPage) : JournalSource {
        val queue = pages.toMutableList()
        val asked = mutableListOf<Long>()
        var cleared = 0

        override suspend fun readJournal(after: Long): JournalPage {
            asked += after
            return if (queue.size > 1) queue.removeAt(0) else queue.single()
        }

        override suspend fun clearJournal() {
            cleared++
        }
    }

    /** The answer of the Rust side, as its tests write it. */
    @Test
    fun aPageFromTheService() {
        val page = JournalPage.parse(
            """{"journal":4000000000,"next":7,"first":3,"more":false,"entries":[
              {"seq":3,"time_ms":10,"last_ms":30,"count":4,"level":"warn","tunnel":"home",
               "event":{"code":"https_failed","reason":"status","status":404}},
              {"seq":4,"time_ms":40,"last_ms":40,"count":1,"level":"info","event":{"code":"start","restored":true}},
              {"seq":5,"time_ms":50,"last_ms":50,"count":1,"level":"error","tunnel":"home",
               "event":{"code":"failed","error":"a \"quoted\" error"}}]}""",
        )
        assertEquals(
            JournalPage(
                4_000_000_000, 7, 3, false,
                listOf(
                    JournalEntry(3, 10, 30, 4, JournalLevel.WARN, "home", "https_failed", mapOf("reason" to "status", "status" to "404")),
                    JournalEntry(4, 40, 40, 1, JournalLevel.INFO, null, "start", mapOf("restored" to "true")),
                    JournalEntry(5, 50, 50, 1, JournalLevel.ERROR, "home", "failed", mapOf("error" to "a \"quoted\" error")),
                ),
            ),
            page,
        )
    }

    @Test
    fun negativePagesThatMakeNoSense() {
        for (text in listOf("", "null", "[]", "{", "{}", """{"journal":"1","next":0,"first":1,"more":false,"entries":[]}""",
            """{"journal":1,"next":0,"first":1,"more":false,"entries":{}}""", """{"journal":1,"next":0,"first":1,"entries":[]}""")) {
            assertNull(JournalPage.parse(text), text)
        }
        val page = JournalPage.parse(
            """{"journal":1,"next":9,"first":1,"more":false,"entries":[
              7, {}, {"seq":1}, {"seq":2,"time_ms":1,"event":{}}, {"seq":"3","time_ms":1,"event":{"code":"stopped"}},
              {"seq":4,"time_ms":5,"level":"strange","event":{"code":"from_the_future","list":[1],"none":null,"n":1}}]}""",
        )
        assertEquals(
            listOf(JournalEntry(4, 5, 5, 1, JournalLevel.INFO, null, "from_the_future", mapOf("n" to "1"))),
            page?.entries,
        )
    }

    @Test
    fun theReaderKeepsUpWithTheJournal() = runBlocking {
        val source = Pages(
            JournalPage(1, 2, 1, true, listOf(entry(1), entry(2))),
            JournalPage(1, 3, 1, false, listOf(entry(3))),
            // Entry 1 fell out, entry 2 was repeated.
            JournalPage(1, 5, 2, false, listOf(entry(4), entry(2, count = 2))),
            JournalPage(1, 5, 2, false, emptyList()),
        )
        val reader = JournalReader(source)
        assertEquals(listOf(entry(1), entry(2), entry(3)), reader.refresh())
        assertEquals(listOf(0L, 2L), source.asked, "a page with more is followed at once")
        assertEquals(listOf(entry(2, count = 2), entry(3), entry(4)), reader.refresh())
        assertEquals(listOf(entry(2, count = 2), entry(3), entry(4)), reader.refresh())
        assertEquals(listOf(0L, 2L, 3L, 5L), source.asked)
    }

    @Test
    fun theReaderStartsAnewWithARestartedService() = runBlocking {
        val source = Pages(
            JournalPage(1, 8, 1, false, listOf(entry(1), entry(2))),
            // Read with the number of the old journal: useless.
            JournalPage(2, 9, 1, false, listOf(entry(9))),
            JournalPage(2, 9, 1, false, listOf(entry(1, "service_started"), entry(9))),
        )
        val reader = JournalReader(source)
        reader.refresh()
        assertEquals(listOf(entry(1, "service_started"), entry(9)), reader.refresh())
        assertEquals(listOf(0L, 8L, 0L), source.asked)
    }

    @Test
    fun clearingForgetsHereAndThere() = runBlocking {
        val source = Pages(
            JournalPage(1, 2, 1, false, listOf(entry(1), entry(2))),
            JournalPage(1, 3, 3, false, emptyList()),
        )
        val reader = JournalReader(source)
        reader.refresh()
        reader.clear()
        assertEquals(1, source.cleared)
        assertEquals(emptyList(), reader.refresh())
    }

    @Test
    fun negativeAnEndlessJournalEndsTheRefresh() = runBlocking {
        val source = Pages(JournalPage(1, 1, 1, true, listOf(entry(1))))
        assertEquals(listOf(entry(1)), JournalReader(source).refresh())
    }

    @Test
    fun negativeErrorsOfTheSourceReachTheReader() {
        val broken = object : JournalSource {
            override suspend fun readJournal(after: Long): JournalPage = throw JournalException("gone")
            override suspend fun clearJournal() = throw JournalException("gone")
        }
        runBlocking {
            assertFailsWith<JournalException> { JournalReader(broken).refresh() }
            assertFailsWith<JournalException> { JournalReader(broken).clear() }
        }
    }

    @Test
    fun timesInTheZoneOfTheDevice() {
        val zone = ZoneId.of("Europe/Moscow")
        // 2026-12-23 21:05:12 UTC is the next day in Moscow.
        assertEquals("24.12.2026", JournalTime.day(1_798_059_912_000, zone))
        assertEquals("00:05:12", JournalTime.clock(1_798_059_912_000, zone))
    }
}
