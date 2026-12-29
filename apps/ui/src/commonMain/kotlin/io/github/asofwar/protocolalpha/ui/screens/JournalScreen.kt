package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalException
import io.github.asofwar.protocolalpha.tunnel.api.JournalLevel
import io.github.asofwar.protocolalpha.tunnel.api.JournalReader
import io.github.asofwar.protocolalpha.tunnel.api.JournalSource
import io.github.asofwar.protocolalpha.tunnel.api.JournalTime
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.GroupedRow
import io.github.asofwar.protocolalpha.ui.HintText
import io.github.asofwar.protocolalpha.ui.Screen
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.SectionHeader
import io.github.asofwar.protocolalpha.ui.StatusColors
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.Symbols
import io.github.asofwar.protocolalpha.ui.journalLine
import io.github.asofwar.protocolalpha.ui.journalRepeats
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** How often the open screen asks for new entries. */
private const val REFRESH_MILLIS = 1_000L

/** What the tunnels tried and why a connection failed, the newest event first (ROADMAP.md T-27). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun JournalScreen(controller: AppController, source: JournalSource, diagnostics: Boolean = false) {
    val reader = remember(source) { JournalReader(source) }
    // The reader takes one call at a time; "clear" may come during a refresh.
    val reading = remember(source) { Mutex() }
    val scope = rememberCoroutineScope()
    var entries by remember(source) { mutableStateOf<List<JournalEntry>?>(null) }
    var problem by remember(source) { mutableStateOf<String?>(null) }

    LaunchedEffect(source) {
        while (true) {
            try {
                entries = reading.withLock { reader.refresh() }
                problem = null
            } catch (e: JournalException) {
                problem = e.message
            }
            delay(REFRESH_MILLIS)
        }
    }

    if (diagnostics) {
        Diagnostics(controller, entries, problem)
        return
    }

    ScreenFrame(
        title = Strings.JOURNAL_TITLE,
        onBack = { controller.back() },
        actions = {
            TextButton({ controller.open(Screen.Diagnostics) }, Modifier.testTag("open-diagnostics")) {
                Text(Strings.DIAGNOSTICS)
            }
        },
    ) {
        val shown = entries.orEmpty()
        FlowRow(Modifier.fillMaxWidth().padding(horizontal = 12.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            val some = shown.isNotEmpty()
            TextButton(onClick = { controller.copyJournal(shown) }, Modifier.testTag("journal-copy"), enabled = some) {
                Text(Strings.COPY)
            }
            TextButton(onClick = { controller.saveJournal(shown) }, Modifier.testTag("journal-save"), enabled = some) {
                Text(Strings.JOURNAL_SAVE)
            }
            TextButton(
                onClick = {
                    scope.launch {
                        try {
                            reading.withLock {
                                reader.clear()
                                entries = emptyList()
                            }
                        } catch (e: JournalException) {
                            problem = e.message
                        }
                    }
                },
                Modifier.testTag("journal-clear"),
                enabled = some,
            ) {
                Text(Strings.JOURNAL_CLEAR)
            }
        }
        problem?.let { JournalError(it) }
        when {
            shown.isNotEmpty() -> JournalEntries(shown)
            entries != null -> HintText(Strings.JOURNAL_EMPTY, Modifier.padding(horizontal = 12.dp))
        }
    }
}

@Composable
internal fun JournalError(text: String) {
    Text(
        text,
        Modifier.padding(horizontal = 28.dp, vertical = 8.dp).testTag("journal-problem"),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.error,
    )
}

@Composable
private fun JournalEntries(entries: List<JournalEntry>) {
    val days = remember(entries) { entries.asReversed().groupBy { JournalTime.day(it.timeMs) } }
    LazyColumn(Modifier.fillMaxSize().testTag("journal"), contentPadding = PaddingValues(bottom = 24.dp)) {
        item(key = "hint") { HintText(Strings.JOURNAL_HINT, Modifier.padding(horizontal = 12.dp)) }
        for ((day, list) in days) {
            item(key = day) { SectionHeader(day) }
            itemsIndexed(list, key = { _, entry -> entry.seq }) { index, entry ->
                GroupedRow(index, list.size, inset = 38.dp, Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                    JournalRow(entry)
                }
            }
        }
    }
}

@Composable
private fun JournalRow(entry: JournalEntry) {
    val colors = MaterialTheme.colorScheme
    val line = journalLine(entry)
    val color = when {
        entry.level == JournalLevel.ERROR -> StatusColors.error
        entry.level == JournalLevel.WARN -> StatusColors.connecting
        entry.code == "connected" || entry.code == "moved" -> StatusColors.up
        else -> StatusColors.down
    }
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp)) {
        Box(Modifier.padding(top = 7.dp).size(8.dp).background(color, CircleShape))
        Column(Modifier.weight(1f).padding(start = 14.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                line.title,
                style = MaterialTheme.typography.bodyLarge,
                color = if (entry.level == JournalLevel.ERROR) colors.error else colors.onSurface,
            )
            for (detail in line.details) {
                Text(detail, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
            }
            Text(
                listOfNotNull(JournalTime.clock(entry.timeMs), entry.tunnel, journalRepeats(entry)).joinToString(" · "),
                style = MaterialTheme.typography.labelMedium,
                color = colors.onSurfaceVariant,
            )
        }
    }
}

/** The row that opens the journal; for groups on other screens. */
@Composable
internal fun JournalLink(controller: AppController) {
    Row(
        Modifier.fillMaxWidth().clickable(role = Role.Button) { controller.open(Screen.Journal) }
            .testTag("open-journal").heightIn(min = 54.dp).padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(Strings.JOURNAL, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Icon(Symbols.chevron, null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
