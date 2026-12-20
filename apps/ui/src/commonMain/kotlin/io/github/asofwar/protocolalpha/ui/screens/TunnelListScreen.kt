package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.Screen
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.StatusColors
import io.github.asofwar.protocolalpha.ui.StatusDot
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import io.github.asofwar.protocolalpha.ui.statusOf

/** Tunnel list with switches, like the main screen of WG Tunnel. */
@Composable
fun TunnelListScreen(controller: AppController) {
    val tunnels by controller.tunnels.collectAsState()
    val state by controller.tunnelState.collectAsState()
    val settings by controller.settings.collectAsState()
    ScreenFrame(title = Strings.APP_NAME) {
        Box(Modifier.fillMaxSize()) {
            if (tunnels.isEmpty()) {
                EmptyState(controller, Modifier.align(Alignment.Center))
            } else {
                LazyColumn(
                    contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 4.dp, bottom = 96.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxSize().testTag("tunnel-list"),
                ) {
                    if (settings.autoTunnel.enabled) {
                        item {
                            Row(Modifier.padding(horizontal = 4.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                                StatusDot(StatusColors.up)
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    Strings.AUTO_ON_BADGE,
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    items(tunnels, key = { it.id }) { entry ->
                        TunnelRow(
                            entry = entry,
                            state = state,
                            onToggle = { on -> controller.setTunnelEnabled(entry.id, on) },
                            onOpen = { controller.open(Screen.TunnelDetail(entry.id)) },
                        )
                    }
                }
                AddButton(controller, Modifier.align(Alignment.BottomEnd).padding(16.dp))
            }
        }
    }
}

@Composable
private fun TunnelRow(entry: TunnelEntry, state: TunnelState, onToggle: (Boolean) -> Unit, onOpen: () -> Unit) {
    val (color, status) = statusOf(state, entry.name)
    val on = (state is TunnelState.Up && state.name == entry.name) ||
        (state is TunnelState.Connecting && state.name == entry.name)
    Card(Modifier.fillMaxWidth().clickable(onClick = onOpen).testTag("tunnel-${entry.name}")) {
        Row(Modifier.padding(horizontal = 16.dp, vertical = 14.dp), verticalAlignment = Alignment.CenterVertically) {
            StatusDot(color)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(entry.name, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    if (color == StatusColors.down) entry.server else status,
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (color == StatusColors.error) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Switch(checked = on, onCheckedChange = onToggle, modifier = Modifier.testTag("switch-${entry.name}"))
        }
    }
}

@Composable
private fun AddButton(controller: AppController, modifier: Modifier) {
    var menu by remember { mutableStateOf(false) }
    Box(modifier) {
        ExtendedFloatingActionButton(
            onClick = { menu = true },
            icon = { Icon(Icons.Default.Add, contentDescription = null) },
            text = { Text(Strings.ADD_TUNNEL) },
            modifier = Modifier.testTag("add"),
        )
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            ImportItems(controller) { menu = false }
        }
    }
}

@Composable
private fun ImportItems(controller: AppController, onDone: () -> Unit) {
    DropdownMenuItem(text = { Text(Strings.IMPORT_FILE) }, onClick = { onDone(); controller.importFromFile() })
    if (controller.platform.traits.canScanQr) {
        DropdownMenuItem(text = { Text(Strings.IMPORT_QR) }, onClick = { onDone(); controller.importFromQr() })
    }
    DropdownMenuItem(text = { Text(Strings.IMPORT_CLIPBOARD) }, onClick = { onDone(); controller.importFromClipboard() })
    DropdownMenuItem(
        text = { Text(Strings.CREATE_MANUALLY) },
        onClick = { onDone(); controller.open(Screen.TunnelEditor(null)) },
    )
}

@Composable
private fun EmptyState(controller: AppController, modifier: Modifier) {
    Column(modifier.padding(32.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(Strings.EMPTY_TITLE, style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(8.dp))
        Text(
            Strings.EMPTY_TEXT,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(20.dp))
        val buttons = buildList<Pair<String, () -> Unit>> {
            add(Strings.IMPORT_FILE to controller::importFromFile)
            if (controller.platform.traits.canScanQr) add(Strings.IMPORT_QR to controller::importFromQr)
            add(Strings.IMPORT_CLIPBOARD to controller::importFromClipboard)
            add(Strings.CREATE_MANUALLY to { controller.open(Screen.TunnelEditor(null)) })
        }
        buttons.forEach { (label, action) ->
            OutlinedButton(onClick = action, modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                Text(label)
            }
        }
    }
}
