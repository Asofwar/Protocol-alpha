package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalLevel
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.DiagnosticRow
import io.github.asofwar.protocolalpha.ui.FormField
import io.github.asofwar.protocolalpha.ui.GroupDivider
import io.github.asofwar.protocolalpha.ui.GroupedRow
import io.github.asofwar.protocolalpha.ui.HintText
import io.github.asofwar.protocolalpha.ui.ListGroup
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.SectionHeader
import io.github.asofwar.protocolalpha.ui.StatusColors
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.SwitchRow
import io.github.asofwar.protocolalpha.ui.Symbols
import io.github.asofwar.protocolalpha.ui.diagnosticRows
import io.github.asofwar.protocolalpha.ui.filtered

/** Search, view and export the same address-free snapshot of the journal. */
@Composable
internal fun Diagnostics(controller: AppController, entries: List<JournalEntry>?, problem: String?) {
    var query by remember { mutableStateOf("") }
    var problems by remember { mutableStateOf(false) }
    val rows = remember(entries) { diagnosticRows(entries.orEmpty()) }
    val shown = remember(rows, query, problems) { rows.filtered(query, problems) }

    ScreenFrame(
        title = Strings.DIAGNOSTICS,
        onBack = { controller.back() },
        actions = {
            IconButton(
                onClick = { controller.copyDiagnostics(shown) },
                modifier = Modifier.testTag("diagnostics-copy"),
                enabled = shown.isNotEmpty(),
            ) { Icon(Symbols.clipboard, Strings.DIAGNOSTICS_COPY) }
            IconButton(
                onClick = { controller.saveDiagnostics(shown) },
                modifier = Modifier.testTag("diagnostics-save"),
                enabled = shown.isNotEmpty(),
            ) { Icon(Symbols.download, Strings.DIAGNOSTICS_SAVE) }
        },
    ) {
        ListGroup {
            FormField(
                Strings.DIAGNOSTICS_SEARCH, query, { query = it },
                Modifier.fillMaxWidth().testTag("diagnostics-search"),
            )
            GroupDivider()
            SwitchRow(Strings.DIAGNOSTICS_PROBLEMS, problems, { problems = it }, tag = "diagnostics-problems")
        }
        problem?.let { JournalError(it) }
        val state = rememberLazyListState()
        // Keep the reader's place as new records arrive. A new search starts at the latest match.
        LaunchedEffect(query, problems) { state.scrollToItem(0) }
        val days = remember(shown) { shown.asReversed().groupBy { it.day } }
        LazyColumn(
            Modifier.fillMaxSize().testTag("diagnostics"), state = state, contentPadding = PaddingValues(bottom = 24.dp),
        ) {
            if (shown.isNotEmpty()) {
                item(key = "hint") {
                    HintText(Strings.diagnosticsHint(shown.size, rows.size), Modifier.padding(horizontal = 12.dp))
                }
            } else if (entries != null && problem == null) {
                item(key = "empty") {
                    HintText(
                        if (rows.isEmpty()) Strings.JOURNAL_EMPTY else Strings.DIAGNOSTICS_NO_RESULTS,
                        Modifier.padding(horizontal = 12.dp).testTag("diagnostics-empty"),
                    )
                }
            }
            for ((day, list) in days) {
                item(key = day) { SectionHeader(day) }
                itemsIndexed(list, key = { _, row -> row.seq }) { index, row ->
                    GroupedRow(index, list.size, inset = 16.dp, Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                        Record(row) { controller.copyDiagnostic(row) }
                    }
                }
            }
        }
    }
}

@Composable
private fun Record(row: DiagnosticRow, copy: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val type = MaterialTheme.typography
    val dot = when (row.level) {
        JournalLevel.ERROR -> StatusColors.error
        JournalLevel.WARN -> StatusColors.connecting
        JournalLevel.INFO -> colors.primary
    }
    Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, bottom = 12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Box(Modifier.size(8.dp).background(dot, CircleShape))
            Text(row.level.name, style = type.labelMedium)
            Text(
                row.clock, Modifier.weight(1f), style = type.labelMedium,
                fontFamily = FontFamily.Monospace, color = colors.onSurfaceVariant,
            )
            IconButton(onClick = copy, modifier = Modifier.testTag("diagnostics-copy-${row.seq}")) {
                Icon(Symbols.clipboard, Strings.DIAGNOSTICS_COPY_LINE, Modifier.size(19.dp), tint = colors.primary)
            }
        }
        Column(Modifier.padding(end = 8.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(row.line.title, style = type.titleMedium)
            for (detail in row.line.details) {
                Text(detail, style = type.bodyMedium, color = colors.onSurfaceVariant)
            }
            row.repeats?.let { Text(it, style = type.bodySmall, color = colors.onSurfaceVariant) }
            Text(
                listOfNotNull(row.profile, row.tag).joinToString(" · "),
                style = type.labelMedium, color = colors.onSurfaceVariant,
            )
        }
    }
}
