package io.github.asofwar.protocolalpha.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState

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

/** Shield and state mark use the same non-secret status as the adjacent text. */
@Composable
internal fun ProfileIcon(color: Color) {
    val colors = MaterialTheme.colorScheme
    val (tint, background) = when (color) {
        StatusColors.up -> colors.tertiary to colors.tertiaryContainer
        StatusColors.error -> colors.error to colors.errorContainer
        else -> colors.primary to colors.primaryContainer
    }
    Box(
        Modifier.size(40.dp).background(background, MaterialTheme.shapes.medium),
        contentAlignment = Alignment.Center,
    ) {
        if (color == StatusColors.connecting) {
            CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.dp)
        } else if (color == StatusColors.error) {
            Icon(Icons.Default.Warning, null, Modifier.size(23.dp), tint = tint)
        } else {
            Icon(Symbols.shield, null, Modifier.size(26.dp), tint = tint)
            if (color == StatusColors.up) Icon(Icons.Default.Check, null, Modifier.size(14.dp), tint = tint)
        }
    }
}

/** An inset group of controls belonging to the same section. */
@Composable
internal fun ListGroup(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = modifier.fillMaxWidth().padding(horizontal = 16.dp),
        shape = MaterialTheme.shapes.large,
    ) {
        Column(content = content)
    }
}

/** Inset grouped appearance for lazy lists without eagerly composing the entire group. */
@Composable
internal fun GroupedRow(index: Int, count: Int, inset: Dp, modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    val top = if (index == 0) 16.dp else 0.dp
    val bottom = if (index == count - 1) 16.dp else 0.dp
    Surface(modifier = modifier, shape = RoundedCornerShape(top, top, bottom, bottom)) {
        Column {
            content()
            if (index < count - 1) HorizontalDivider(Modifier.padding(start = inset), thickness = 0.5.dp)
        }
    }
}

@Composable
internal fun GroupDivider() {
    HorizontalDivider(Modifier.padding(start = 16.dp), thickness = 0.5.dp)
}

/** Section title inside a screen. */
@Composable
fun SectionHeader(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.padding(start = 28.dp, end = 24.dp, top = 22.dp, bottom = 7.dp).semantics { heading() },
    )
}

/** Secondary text inside a group. */
@Composable
fun HintText(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.padding(horizontal = 16.dp, vertical = 5.dp),
    )
}

/** Stacks long values under their labels, keeping the full copy action available. */
@Composable
fun InfoRow(label: String, value: String, monospace: Boolean = false, onCopy: (() -> Unit)? = null) {
    val colors = MaterialTheme.colorScheme
    Column(
        Modifier.fillMaxWidth()
            .then(if (onCopy != null) Modifier.clickable(onClickLabel = Strings.COPY, onClick = onCopy) else Modifier)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(label, Modifier.weight(1f), style = MaterialTheme.typography.labelMedium, color = colors.onSurfaceVariant)
            if (onCopy != null) {
                Text(Strings.COPY, Modifier.padding(start = 8.dp), style = MaterialTheme.typography.labelMedium, color = colors.primary)
            }
        }
        Text(
            value,
            style = if (monospace) MaterialTheme.typography.bodyMedium else MaterialTheme.typography.bodyLarge,
            fontFamily = if (monospace) FontFamily.Monospace else null,
        )
    }
}

/** The containing switch or row owns the single focus and accessibility target. */
@Composable
private fun SwitchTrack(checked: Boolean, enabled: Boolean) {
    val colors = MaterialTheme.colorScheme
    val offset by animateDpAsState(if (checked) 20.dp else 0.dp, tween(190))
    val color by animateColorAsState(if (checked) StatusColors.up else colors.surfaceContainerHighest, tween(160))
    Box(Modifier.size(51.dp, 31.dp).alpha(if (enabled) 1f else 0.48f).background(color, CircleShape).padding(2.dp)) {
        Box(Modifier.offset(x = offset).size(27.dp).shadow(2.dp, CircleShape).background(Color.White, CircleShape))
    }
}

/** Separate on/off control for a profile that also has a details action. */
@Composable
internal fun TrafficSwitch(name: String, checked: Boolean, tag: String, onChange: (Boolean) -> Unit) {
    Box(
        Modifier.size(63.dp, 48.dp).clip(MaterialTheme.shapes.large)
            .toggleable(checked, role = Role.Switch, onValueChange = onChange)
            .semantics { contentDescription = name }
            .testTag(tag),
        contentAlignment = Alignment.Center,
    ) {
        SwitchTrack(checked, true)
    }
}

/** A setting with one switch action for both the label and the track. */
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
        Modifier.fillMaxWidth().heightIn(min = 54.dp)
            .toggleable(checked, enabled = enabled, role = Role.Switch, onValueChange = onChange)
            .then(if (tag != null) Modifier.testTag(tag) else Modifier)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            val colors = MaterialTheme.colorScheme
            Text(title, style = MaterialTheme.typography.bodyLarge, color = if (enabled) colors.onSurface else colors.onSurfaceVariant)
            if (subtitle != null) {
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
            }
        }
        Spacer(Modifier.width(12.dp))
        SwitchTrack(checked, enabled)
    }
}

/** One option of a [ChoiceRow]. */
data class Choice<T>(val value: T, val label: String)

/** The entire row opens one picker, including when activated by keyboard. */
@Composable
fun <T> ChoiceRow(title: String, current: T, choices: List<Choice<T>>, onChange: (T) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    val colors = MaterialTheme.colorScheme
    Box {
        val value = choices.firstOrNull { it.value == current }?.label.orEmpty()
        Row(
            Modifier.fillMaxWidth().heightIn(min = 52.dp).clickable(role = Role.Button) { expanded = true }
                .padding(horizontal = 16.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            BoxWithConstraints(Modifier.weight(1f)) {
                if (maxWidth < 300.dp * LocalDensity.current.fontScale) {
                    Column {
                        Text(title, style = MaterialTheme.typography.bodyLarge)
                        Text(value, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
                    }
                } else {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(title, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                        Text(
                            value,
                            Modifier.weight(1f).padding(start = 8.dp),
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.onSurfaceVariant,
                            textAlign = TextAlign.End,
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
            Icon(Icons.Default.KeyboardArrowDown, null, Modifier.size(20.dp), tint = colors.onSurfaceVariant)
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }, shape = MaterialTheme.shapes.large) {
            choices.forEach { choice ->
                DropdownMenuItem(
                    text = { Text(choice.label) },
                    trailingIcon = {
                        if (choice.value == current) Icon(Icons.Default.Check, null, tint = colors.primary)
                    },
                    onClick = {
                        expanded = false
                        onChange(choice.value)
                    },
                )
            }
        }
    }
}

/** An inline field for a grouped form. */
@Composable
internal fun FormField(
    label: String,
    value: String,
    onChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    numeric: Boolean = false,
    maxLines: Int = 1,
) {
    val colors = MaterialTheme.colorScheme
    TextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        placeholder = placeholder?.let { { Text(it) } },
        singleLine = maxLines == 1,
        maxLines = maxLines,
        keyboardOptions = if (numeric) KeyboardOptions(keyboardType = KeyboardType.Number) else KeyboardOptions.Default,
        colors = TextFieldDefaults.colors(
            focusedContainerColor = colors.surface,
            unfocusedContainerColor = colors.surface,
            unfocusedIndicatorColor = Color.Transparent,
            focusedIndicatorColor = colors.primary,
        ),
        modifier = modifier,
    )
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
    Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp)) {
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
            FormField(placeholder, text, { text = it }, Modifier.weight(1f))
            IconButton(
                onClick = {
                    val entry = text.trim()
                    if (entry.isNotEmpty() && entry !in entries) onChange(entries + entry)
                    text = ""
                },
            ) {
                Icon(Icons.Default.Add, contentDescription = Strings.AUTO_ADD, tint = MaterialTheme.colorScheme.primary)
            }
        }
        if (extraAction != null) extraAction()
    }
}
