package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.tunnel.api.Padding
import io.github.asofwar.protocolalpha.tunnel.api.TransportMode
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.tunnel.api.TunnelStats
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.EntryListEditor
import io.github.asofwar.protocolalpha.ui.HintText
import io.github.asofwar.protocolalpha.ui.InfoRow
import io.github.asofwar.protocolalpha.ui.ProfileView
import io.github.asofwar.protocolalpha.ui.Screen
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.SectionHeader
import io.github.asofwar.protocolalpha.ui.StatusDot
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.formatAgo
import io.github.asofwar.protocolalpha.ui.formatBytes
import io.github.asofwar.protocolalpha.ui.shortKey
import io.github.asofwar.protocolalpha.ui.statusOf
import io.github.asofwar.protocolalpha.ui.transportLabel
import kotlinx.coroutines.delay

/** One tunnel: switch, live counters, settings, Wi-Fi mapping and actions. */
@Composable
fun TunnelDetailScreen(controller: AppController, id: String) {
    val tunnels by controller.tunnels.collectAsState()
    val state by controller.tunnelState.collectAsState()
    val entry = tunnels.firstOrNull { it.id == id }
    var view by remember(id) { mutableStateOf<ProfileView?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }
    var confirmExport by remember { mutableStateOf(false) }

    // Reload when the stored tunnel changes (an edit or a new app list).
    LaunchedEffect(id, entry) { view = if (entry != null) controller.describe(id) else null }

    ScreenFrame(
        title = entry?.name ?: "",
        onBack = { controller.back() },
        actions = {
            IconButton(onClick = { controller.open(Screen.TunnelEditor(id)) }, modifier = Modifier.testTag("edit")) {
                Icon(Icons.Default.Edit, contentDescription = Strings.EDIT)
            }
            IconButton(onClick = { confirmExport = true }, modifier = Modifier.testTag("export")) {
                Icon(Icons.Default.Share, contentDescription = Strings.EXPORT)
            }
            IconButton(onClick = { confirmDelete = true }, modifier = Modifier.testTag("delete")) {
                Icon(Icons.Default.Delete, contentDescription = Strings.DELETE)
            }
        },
    ) {
        if (entry != null) Column(
            Modifier.fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .windowInsetsPadding(WindowInsets.navigationBars)
                .padding(bottom = 24.dp),
        ) {
            StatusCard(controller, entry.name, id, state)
            val profile = view
            if (profile != null) ProfileSections(controller, id, profile, entry.wifiEntries)
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text(Strings.DELETE_TITLE) },
            text = { Text(Strings.DELETE_TEXT) },
            confirmButton = {
                TextButton(onClick = { confirmDelete = false; controller.deleteTunnel(id) }, modifier = Modifier.testTag("confirm-delete")) {
                    Text(Strings.DELETE)
                }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text(Strings.CANCEL) } },
        )
    }
    if (confirmExport) {
        AlertDialog(
            onDismissRequest = { confirmExport = false },
            title = { Text(Strings.EXPORT_TITLE) },
            text = { Text(Strings.EXPORT_TEXT) },
            // Both ways out carry the private key, so both come after the warning.
            confirmButton = {
                if (controller.platform.traits.canShowQr) {
                    TextButton(onClick = { confirmExport = false; controller.showTunnelQr(id) }, modifier = Modifier.testTag("export-qr")) {
                        Text(Strings.EXPORT_QR)
                    }
                }
                TextButton(onClick = { confirmExport = false; controller.exportTunnel(id) }, modifier = Modifier.testTag("export-file")) {
                    Text(Strings.EXPORT_FILE)
                }
            },
            dismissButton = { TextButton(onClick = { confirmExport = false }) { Text(Strings.CANCEL) } },
        )
    }
}

@Composable
private fun StatusCard(controller: AppController, name: String, id: String, state: TunnelState) {
    val (color, status) = statusOf(state, name)
    val mine = state is TunnelState.Up && state.name == name || state is TunnelState.Connecting && state.name == name
    var stats by remember { mutableStateOf(TunnelStats.EMPTY) }
    var now by remember { mutableLongStateOf(controller.platform.nowMillis()) }
    LaunchedEffect(mine) {
        while (mine) {
            stats = controller.stats()
            now = controller.platform.nowMillis()
            delay(1000)
        }
    }
    Card(Modifier.fillMaxWidth().padding(12.dp)) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            StatusDot(color)
            Spacer(Modifier.width(12.dp))
            Text(status, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            Switch(
                checked = mine,
                onCheckedChange = { controller.setTunnelEnabled(id, it) },
                modifier = Modifier.testTag("detail-switch"),
            )
        }
        if (mine) {
            stats.transport?.let { InfoRow(Strings.TRANSPORT, transportLabel(it)) }
            stats.endpoint?.let { InfoRow(Strings.ENDPOINT_NOW, it) }
            InfoRow(Strings.RECEIVED, formatBytes(stats.rxBytes))
            InfoRow(Strings.SENT, formatBytes(stats.txBytes))
            InfoRow(Strings.LAST_HANDSHAKE, formatAgo(stats.lastHandshakeMs, now))
        }
    }
}


@Composable
private fun ProfileSections(controller: AppController, id: String, profile: ProfileView, wifiEntries: List<String>) {
    SectionHeader(Strings.SECTION_INTERFACE)
    InfoRow(Strings.PUBLIC_KEY, profile.publicKey, monospace = true) {
        controller.platform.copyToClipboard(profile.publicKey, sensitive = false)
    }
    profile.pqPublicKey?.let { key ->
        InfoRow(Strings.PQ_PUBLIC_KEY, shortKey(key), monospace = true) {
            controller.platform.copyToClipboard(key, sensitive = false)
        }
    }
    InfoRow(Strings.ADDRESSES, profile.addresses.joinToString(", "))
    InfoRow(Strings.DNS, profile.dns.joinToString(", ").ifEmpty { Strings.DEFAULT })
    InfoRow(Strings.MTU, profile.mtu?.toString() ?: Strings.DEFAULT)
    InfoRow(Strings.PADDING, paddingLabel(profile.padding))
    HorizontalDivider(Modifier.padding(top = 8.dp))

    SectionHeader(Strings.SECTION_SERVER)
    InfoRow(Strings.SERVER_KEY, profile.serverKey, monospace = true)
    profile.serverPqKey?.let { InfoRow(Strings.SERVER_PQ_KEY, shortKey(it), monospace = true) }
    InfoRow(Strings.PQ_PROTECTION, pqLabel(profile))
    profile.endpoint?.let { InfoRow(Strings.UDP_ENDPOINT, it) }
    profile.httpsEndpoint?.let { InfoRow(Strings.HTTPS_ENDPOINT, it) }
    InfoRow(Strings.TRANSPORT, transportModeLabel(profile.transport))
    InfoRow(Strings.ALLOWED_IPS, profile.allowedIps.joinToString(", "))
    InfoRow(Strings.KEEPALIVE, profile.keepalive?.toString() ?: Strings.DEFAULT)
    InfoRow(Strings.PSK, if (profile.hasPsk) Strings.PSK_SET else Strings.PSK_NONE)
    HorizontalDivider(Modifier.padding(top = 8.dp))

    SectionHeader(Strings.SECTION_AUTO)
    HintText(Strings.WIFI_FOR_TUNNEL)
    EntryListEditor(
        entries = wifiEntries,
        onChange = { controller.setWifiEntries(id, it) },
        placeholder = Strings.AUTO_ENTRY,
    )
    HintText(Strings.WIFI_FOR_TUNNEL_HINT)

    if (controller.platform.traits.supportsSplitTunneling) {
        HorizontalDivider(Modifier.padding(top = 8.dp))
        SectionHeader(Strings.SECTION_APPS)
        val apps = when {
            profile.includedApps.isNotEmpty() -> "${Strings.APPS_ONLY}: ${profile.includedApps.size}"
            profile.excludedApps.isNotEmpty() -> "${Strings.APPS_EXCEPT}: ${profile.excludedApps.size}"
            else -> Strings.APPS_ALL
        }
        Row(Modifier.fillMaxWidth().padding(end = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(apps, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f).padding(start = 16.dp))
            TextButton(onClick = { controller.open(Screen.SplitTunnel(id)) }) { Text(Strings.EDIT) }
        }
    }
}

/** Whether the tunnel's handshake is post-quantum (SPEC.md §4.7). */
internal fun pqLabel(profile: ProfileView): String = when {
    profile.postQuantum -> Strings.PQ_ON
    profile.pqPublicKey != null -> Strings.PQ_NO_SERVER_KEY
    else -> Strings.PQ_OFF
}

/** Label of a padding mode. */
internal fun paddingLabel(padding: Padding?): String = when (padding) {
    null -> Strings.DEFAULT
    Padding.NONE -> Strings.PADDING_NONE
    Padding.BUCKET -> Strings.PADDING_BUCKET
    Padding.RANDOM -> Strings.PADDING_RANDOM
}

/** Label of a transport mode. */
internal fun transportModeLabel(mode: TransportMode?): String = when (mode) {
    null, TransportMode.AUTO -> Strings.TRANSPORT_AUTO
    TransportMode.UDP -> Strings.TRANSPORT_UDP
    TransportMode.HTTPS -> Strings.TRANSPORT_HTTPS
}
