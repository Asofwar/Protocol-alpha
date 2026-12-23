package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.GroupedRow
import io.github.asofwar.protocolalpha.ui.ListGroup
import io.github.asofwar.protocolalpha.ui.ProfileIcon
import io.github.asofwar.protocolalpha.ui.Screen
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.StatusColors
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.Symbols
import io.github.asofwar.protocolalpha.ui.TrafficSwitch
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import io.github.asofwar.protocolalpha.ui.isActive
import io.github.asofwar.protocolalpha.ui.statusOf
import io.github.asofwar.protocolalpha.ui.tunnelName

/** Profiles appear in their stored order. Opening one and toggling it are separate targets. */
@Composable
fun TunnelListScreen(controller: AppController) {
    val tunnels by controller.tunnels.collectAsState()
    val state by controller.tunnelState.collectAsState()
    val settings by controller.settings.collectAsState()
    val actions = remember(controller) {
        buildList {
            add(ImportAction(Strings.IMPORT_FILE, Symbols.file, controller::importFromFile))
            if (controller.platform.traits.canScanQr) {
                add(ImportAction(Strings.IMPORT_QR, Symbols.qr, controller::importFromQr))
            }
            add(ImportAction(Strings.IMPORT_CLIPBOARD, Symbols.clipboard, controller::importFromClipboard))
            add(ImportAction(Strings.CREATE_MANUALLY, Icons.Default.Edit) { controller.open(Screen.TunnelEditor(null)) })
        }
    }
    ScreenFrame(
        title = Strings.TAB_TUNNELS,
        actions = { if (tunnels.isNotEmpty()) AddButton(actions) },
    ) {
        UpdateBanner(controller)
        if (tunnels.isEmpty()) {
            EmptyState(actions, controller.platform.traits.canScanQr)
        } else {
            LazyColumn(
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 2.dp),
                modifier = Modifier.fillMaxSize().testTag("tunnel-list"),
            ) {
                itemsIndexed(tunnels, key = { _, entry -> entry.id }) { i, entry ->
                    GroupedRow(i, tunnels.size, inset = 68.dp) {
                        TunnelRow(
                            entry = entry,
                            state = state,
                            onToggle = { controller.setTunnelEnabled(entry.id, it) },
                            onOpen = { controller.open(Screen.TunnelDetail(entry.id)) },
                        )
                    }
                }
                if (settings.autoTunnel.enabled) {
                    item {
                        AutoShortcut { controller.selectTab(Screen.AutoTunnel) }
                    }
                }
            }
        }
    }
}

@Composable
private fun TunnelRow(entry: TunnelEntry, state: TunnelState, onToggle: (Boolean) -> Unit, onOpen: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val (color, status) = statusOf(state, entry.name)
    val on = state.isActive && state.tunnelName == entry.name
    Row(Modifier.fillMaxWidth().padding(end = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        Row(
            Modifier.weight(1f).clickable(role = Role.Button, onClick = onOpen)
                .testTag("tunnel-${entry.name}").padding(start = 16.dp, top = 15.dp, end = 4.dp, bottom = 15.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            ProfileIcon(color)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        entry.name,
                        modifier = Modifier.weight(1f, fill = false),
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Icon(Symbols.chevron, null, Modifier.padding(start = 3.dp).size(15.dp), tint = colors.outline)
                }
                Text(
                    if (color == StatusColors.down) entry.server else status,
                    style = MaterialTheme.typography.bodySmall,
                    color = when (color) {
                        StatusColors.up -> colors.tertiary
                        StatusColors.error -> colors.error
                        else -> colors.onSurfaceVariant
                    },
                    maxLines = if (color == StatusColors.error) 3 else 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        TrafficSwitch(entry.name, on, "switch-${entry.name}", onToggle)
    }
}

@Composable
private fun AutoShortcut(onClick: () -> Unit) {
    Row(
        Modifier.padding(top = 12.dp).fillMaxWidth().clip(MaterialTheme.shapes.large)
            .clickable(role = Role.Button, onClick = onClick).testTag("auto-shortcut")
            .heightIn(min = 48.dp).padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val colors = MaterialTheme.colorScheme
        Icon(Symbols.automatic, null, Modifier.size(18.dp), tint = colors.primary)
        Text(
            Strings.AUTO_ON_BADGE,
            Modifier.weight(1f).padding(horizontal = 8.dp),
            style = MaterialTheme.typography.bodyMedium,
            color = colors.primary,
        )
        Icon(Symbols.chevron, null, Modifier.size(18.dp), tint = colors.primary)
    }
}

private data class ImportAction(val label: String, val icon: ImageVector, val run: () -> Unit)

@Composable
private fun AddButton(actions: List<ImportAction>) {
    val colors = MaterialTheme.colorScheme
    var menu by remember { mutableStateOf(false) }
    Box {
        IconButton(onClick = { menu = true }, modifier = Modifier.testTag("add")) {
            Icon(
                Icons.Default.Add,
                contentDescription = Strings.ADD_TUNNEL,
                tint = colors.onPrimary,
                modifier = Modifier.size(36.dp).background(colors.primary, CircleShape).padding(5.dp),
            )
        }
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }, shape = MaterialTheme.shapes.large) {
            actions.forEach { action ->
                DropdownMenuItem(
                    text = { Text(action.label) },
                    leadingIcon = { Icon(action.icon, null, tint = colors.primary) },
                    onClick = {
                        menu = false
                        action.run()
                    },
                )
            }
        }
    }
}

@Composable
private fun EmptyState(actions: List<ImportAction>, canScanQr: Boolean) {
    val colors = MaterialTheme.colorScheme
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(bottom = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(
            Symbols.shield,
            null,
            tint = colors.primary,
            modifier = Modifier.size(70.dp).background(colors.primaryContainer, RoundedCornerShape(20.dp)).padding(12.dp),
        )
        Text(
            Strings.EMPTY_TITLE,
            modifier = Modifier.padding(start = 24.dp, end = 24.dp, top = 16.dp),
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
        )
        if (canScanQr) {
            Text(
                Strings.EMPTY_TEXT,
                modifier = Modifier.widthIn(max = 450.dp).padding(start = 28.dp, end = 28.dp, top = 8.dp),
                style = MaterialTheme.typography.bodyMedium,
                color = colors.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
        ListGroup(Modifier.widthIn(max = 470.dp).padding(top = 26.dp)) {
            actions.forEachIndexed { i, action ->
                if (i > 0) HorizontalDivider(Modifier.padding(start = 52.dp), thickness = 0.5.dp)
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 55.dp).clickable(role = Role.Button, onClick = action.run)
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(action.icon, null, Modifier.size(23.dp), tint = colors.primary)
                    Text(
                        action.label,
                        Modifier.weight(1f).padding(horizontal = 13.dp),
                        style = MaterialTheme.typography.bodyLarge,
                        color = colors.primary,
                    )
                    Icon(Symbols.chevron, null, Modifier.size(18.dp), tint = colors.outline)
                }
            }
        }
    }
}
