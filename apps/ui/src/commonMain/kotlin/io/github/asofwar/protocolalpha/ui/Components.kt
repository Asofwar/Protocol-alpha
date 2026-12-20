package io.github.asofwar.protocolalpha.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState

/** Small coloured dot for a tunnel state. */
@Composable
fun StatusDot(color: Color, modifier: Modifier = Modifier) {
    Box(modifier.size(12.dp).clip(CircleShape).background(color))
}

/** Colour and text of [state] for the tunnel named [name]. */
fun statusOf(state: TunnelState, name: String): Pair<Color, String> = when {
    state is TunnelState.Up && state.name == name ->
        StatusColors.up to "${Strings.STATE_UP} · ${transportLabel(state.transport)}"
    state is TunnelState.Connecting && state.name == name -> StatusColors.connecting to Strings.STATE_CONNECTING
    state is TunnelState.Error && state.name == name -> StatusColors.error to "${Strings.STATE_ERROR}: ${state.message}"
    else -> StatusColors.down to Strings.STATE_DOWN
}

/** Short name of a transport. */
fun transportLabel(transport: Transport): String = when (transport) {
    Transport.UDP -> Strings.TRANSPORT_UDP
    Transport.HTTPS -> Strings.TRANSPORT_HTTPS
}

/** Section title inside a screen. */
@Composable
fun SectionHeader(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = modifier.padding(start = 16.dp, end = 16.dp, top = 20.dp, bottom = 6.dp),
    )
}

/** Muted explanation under a setting. */
@Composable
fun HintText(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.padding(horizontal = 16.dp, vertical = 2.dp),
    )
}

/** Label and value in one row; [onCopy] adds a copy action. */
@Composable
fun InfoRow(label: String, value: String, monospace: Boolean = false, onCopy: (() -> Unit)? = null) {
    Row(
        Modifier.fillMaxWidth()
            .then(if (onCopy != null) Modifier.clickable(onClick = onCopy) else Modifier)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                value,
                style = MaterialTheme.typography.bodyLarge,
                fontFamily = if (monospace) FontFamily.Monospace else null,
            )
        }
        if (onCopy != null) {
            Text(Strings.COPY, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
        }
    }
}

/** A setting with a switch. */
@Composable
fun SwitchRow(
    title: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    subtitle: String? = null,
    enabled: Boolean = true,
    tag: String? = null,
) {
    Row(
        Modifier.fillMaxWidth()
            .clickable(enabled = enabled) { onChange(!checked) }
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            if (subtitle != null) {
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = onChange,
            enabled = enabled,
            modifier = if (tag != null) Modifier.testTag(tag) else Modifier,
        )
    }
}

/** One option of a [ChoiceRow]. */
data class Choice<T>(val value: T, val label: String)

/** A labelled dropdown that picks one of [choices]. */
@Composable
fun <T> ChoiceRow(title: String, current: T, choices: List<Choice<T>>, onChange: (T) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Row(
        Modifier.fillMaxWidth().clickable { expanded = true }.padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(title, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Box {
            TextButton(onClick = { expanded = true }) {
                Text(choices.firstOrNull { it.value == current }?.label ?: "")
            }
            DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                choices.forEach { choice ->
                    DropdownMenuItem(
                        text = { Text(choice.label) },
                        onClick = {
                            expanded = false
                            onChange(choice.value)
                        },
                    )
                }
            }
        }
    }
}

/**
 * Editable list of short entries (Wi-Fi names) as chips, with a field to add one.
 * [extraAction] adds a button such as "add the current network".
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EntryListEditor(
    entries: List<String>,
    onChange: (List<String>) -> Unit,
    placeholder: String,
    extraAction: (@Composable () -> Unit)? = null,
) {
    var text by remember { mutableStateOf("") }
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        if (entries.isNotEmpty()) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                entries.forEach { entry ->
                    InputChip(
                        selected = false,
                        onClick = { onChange(entries - entry) },
                        label = { Text(entry) },
                        trailingIcon = { Icon(Icons.Default.Close, contentDescription = Strings.DELETE, Modifier.size(16.dp)) },
                    )
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                label = { Text(placeholder) },
                singleLine = true,
                modifier = Modifier.weight(1f),
            )
            IconButton(
                onClick = {
                    val entry = text.trim()
                    if (entry.isNotEmpty() && entry !in entries) onChange(entries + entry)
                    text = ""
                },
            ) {
                Icon(Icons.Default.Add, contentDescription = Strings.AUTO_ADD)
            }
        }
        if (extraAction != null) extraAction()
    }
}
