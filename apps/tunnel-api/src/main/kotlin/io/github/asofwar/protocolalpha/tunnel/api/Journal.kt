package io.github.asofwar.protocolalpha.tunnel.api

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.TreeMap

/** How bad an event of the connection journal is. */
public enum class JournalLevel {
    /** The normal course of things. */
    INFO,

    /** Something does not work, and the tunnel goes on trying. */
    WARN,

    /** The tunnel stopped. */
    ERROR,
}

/**
 * One event of the connection journal (`crates/alpha-cli/src/journal.rs`,
 * docs/desktop-service.md): a code with a few values, not a finished sentence.
 * It never holds a key; [values] may hold the server's address.
 */
public data class JournalEntry(
    /** Number of the entry, growing. */
    val seq: Long,
    /** When it happened (ms since the epoch). */
    val timeMs: Long,
    /** When it happened for the last time; [timeMs] unless repeated. */
    val lastMs: Long,
    /** How many times it happened. */
    val count: Long,
    /** How bad it is. */
    val level: JournalLevel,
    /** Name of the tunnel, or null for an event of the service. */
    val tunnel: String?,
    /** What happened, such as `connected`; an app may meet codes it does not know. */
    val code: String,
    /** The values of the event by their names, such as `server`. */
    val values: Map<String, String>,
)

/** Entries that are new or changed since the last read. */
public data class JournalPage(
    /** Identifies the running journal; when it changes, everything read before is void. */
    val journal: Long,
    /** Pass this to the next [JournalSource.readJournal]. */
    val next: Long,
    /** Entries with a smaller number are gone. */
    val first: Long,
    /** More entries wait: read again at once. */
    val more: Boolean,
    /** The entries; one with a known number replaces the older copy. */
    val entries: List<JournalEntry>,
) {
    /** Reads the answer of the Rust side. */
    public companion object {
        /** The page in [text], or null when it is not one. Entries that make no sense are left out. */
        public fun parse(text: String): JournalPage? {
            val page = runCatching { Json.parseToJsonElement(text) }.getOrNull() as? JsonObject ?: return null
            return JournalPage(
                journal = page.long("journal") ?: return null,
                next = page.long("next") ?: return null,
                first = page.long("first") ?: return null,
                more = (page["more"] as? JsonPrimitive)?.booleanOrNull ?: return null,
                entries = (page["entries"] as? JsonArray ?: return null).mapNotNull { (it as? JsonObject)?.let(::entry) },
            )
        }

        private fun entry(json: JsonObject): JournalEntry? {
            val event = json["event"] as? JsonObject ?: return null
            val time = json.long("time_ms") ?: return null
            return JournalEntry(
                seq = json.long("seq") ?: return null,
                timeMs = time,
                lastMs = json.long("last_ms") ?: time,
                count = json.long("count") ?: 1,
                level = when (json.text("level")) {
                    "error" -> JournalLevel.ERROR
                    "warn" -> JournalLevel.WARN
                    else -> JournalLevel.INFO
                },
                tunnel = json.text("tunnel"),
                code = event.text("code") ?: return null,
                values = event.entries.mapNotNull { (key, value) ->
                    if (key == "code" || value !is JsonPrimitive || value is JsonNull) null else key to value.content
                }.toMap(),
            )
        }

        private fun JsonObject.long(key: String): Long? =
            (this[key] as? JsonPrimitive)?.takeUnless { it.isString }?.longOrNull

        private fun JsonObject.text(key: String): String? =
            (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
    }
}

/** Optional on backends that keep a connection journal (ROADMAP.md T-27). */
public interface JournalSource {
    /** What changed after [after]: 0, or [JournalPage.next] of the page before. Throws [JournalException]. */
    public suspend fun readJournal(after: Long): JournalPage

    /** Forgets every entry. Throws [JournalException]. */
    public suspend fun clearJournal()
}

/** The journal cannot be read or cleared; [message] is a text for the user. */
public class JournalException(message: String) : Exception(message)

/**
 * A reader's copy of the journal of [source]. Not safe for calls at the same
 * time.
 */
public class JournalReader(private val source: JournalSource) {
    private val entries = TreeMap<Long, JournalEntry>()
    private var journal: Long? = null
    private var next = 0L

    /** Reads what is new and returns all entries, the oldest first. Throws [JournalException]. */
    public suspend fun refresh(): List<JournalEntry> {
        // A journal holds a few pages at most.
        repeat(MAX_PAGES) {
            val page = source.readJournal(next)
            if (journal != page.journal) {
                // The service restarted and numbers its entries anew.
                val stale = next != 0L
                entries.clear()
                next = 0
                journal = page.journal
                if (stale) return@repeat
            }
            for (entry in page.entries) entries[entry.seq] = entry
            entries.headMap(page.first).clear()
            next = page.next
            if (!page.more) return entries.values.toList()
        }
        return entries.values.toList()
    }

    /** Forgets every entry, here and at the source. Throws [JournalException]. */
    public suspend fun clear() {
        source.clearJournal()
        entries.clear()
    }

    private companion object {
        const val MAX_PAGES = 64
    }
}

/** Dates and times of the journal in the time zone of the device. */
public object JournalTime {
    private val DAY = DateTimeFormatter.ofPattern("dd.MM.yyyy")
    private val CLOCK = DateTimeFormatter.ofPattern("HH:mm:ss")

    /** The day of [timeMs], as `23.12.2026`. */
    public fun day(timeMs: Long): String = day(timeMs, ZoneId.systemDefault())

    /** The time of day of [timeMs], as `09:05:12`. */
    public fun clock(timeMs: Long): String = clock(timeMs, ZoneId.systemDefault())

    internal fun day(timeMs: Long, zone: ZoneId): String = DAY.format(Instant.ofEpochMilli(timeMs).atZone(zone))

    internal fun clock(timeMs: Long, zone: ZoneId): String = CLOCK.format(Instant.ofEpochMilli(timeMs).atZone(zone))
}
