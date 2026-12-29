package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import io.github.asofwar.protocolalpha.tunnel.api.ExitChecker
import io.github.asofwar.protocolalpha.tunnel.api.Padding
import io.github.asofwar.protocolalpha.tunnel.api.TransportMode
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.tunnel.api.TunnelStats
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.EntryListEditor
import io.github.asofwar.protocolalpha.ui.GroupDivider
import io.github.asofwar.protocolalpha.ui.HintText
import io.github.asofwar.protocolalpha.ui.InfoRow
import io.github.asofwar.protocolalpha.ui.ListGroup
import io.github.asofwar.protocolalpha.ui.ProfileIcon
import io.github.asofwar.protocolalpha.ui.ProfileView
import io.github.asofwar.protocolalpha.ui.Screen
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.SectionHeader
import io.github.asofwar.protocolalpha.ui.StatusColors
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.TrafficSwitch
import io.github.asofwar.protocolalpha.ui.formatAgo
import io.github.asofwar.protocolalpha.ui.formatBytes
import io.github.asofwar.protocolalpha.ui.isActive
import io.github.asofwar.protocolalpha.ui.shortKey
import io.github.asofwar.protocolalpha.ui.statusOf
import io.github.asofwar.protocolalpha.ui.transportLabel
import io.github.asofwar.protocolalpha.ui.tunnelName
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
        title = null,
        onBack = { controller.back() },
        actions = {
            IconButton(onClick = { controller.open(Screen.TunnelEditor(id)) }, modifier = Modifier.testTag("edit")) {
                Icon(Icons.Default.Edit, contentDescription = Strings.EDIT)
            }
            IconButton(onClick = { confirmExport = true }, modifier = Modifier.testTag("export")) {
                Icon(Icons.Default.Share, contentDescription = Strings.EXPORT)
            }
            IconButton(onClick = { confirmDelete = true }, modifier = Modifier.testTag("delete")) {
                Icon(Icons.Default.Delete, contentDescription = Strings.DELETE, tint = MaterialTheme.colorScheme.error)
            }
        },
    ) {
        if (entry != null) {
            Column(
                Modifier.fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(bottom = 24.dp),
            ) {
                Text(
                    entry.name,
                    modifier = Modifier.padding(start = 20.dp, end = 20.dp, bottom = 16.dp).semantics { heading() },
                    style = MaterialTheme.typography.headlineMedium,
                )
                ProfileStatus(controller, entry.name, id, state)
                if (controller.journal != null) ListGroup(Modifier.padding(top = 12.dp)) { JournalLink(controller) }
                val profile = view
                val checker = controller.backend as? ExitChecker
                if (profile != null && checker != null && state is TunnelState.Up && state.tunnelName == entry.name) {
                    androidx.compose.runtime.key(id, state) {
                        ExitSection(entry.name, profile, checker)
                    }
                }
                if (profile != null) ProfileSections(controller, id, profile, entry.wifiEntries)
            }
        }
    }

    if (confirmDelete) {
        ActionDialog(Strings.DELETE_TITLE, entry?.name, Strings.DELETE_TEXT, onDismiss = { confirmDelete = false }) {
            DialogAction(Strings.DELETE, "confirm-delete", destructive = true) {
                confirmDelete = false
                controller.deleteTunnel(id)
            }
        }
    }
    if (confirmExport) {
        // Both ways out carry the private key, so both come after the warning.
        ActionDialog(Strings.EXPORT_TITLE, entry?.name, Strings.EXPORT_TEXT, onDismiss = { confirmExport = false }) {
            if (controller.platform.traits.canShowQr) {
                DialogAction(Strings.EXPORT_QR, "export-qr") {
                    confirmExport = false
                    controller.showTunnelQr(id)
                }
            }
            DialogAction(Strings.EXPORT_FILE, "export-file") {
                confirmExport = false
                controller.exportTunnel(id)
            }
        }
    }
}

/** A network request is only allowed after the user confirms the origin shown here. */
@Composable
fun InvitationDialog(domain: String, onDismiss: () -> Unit, accept: () -> Unit) {
    ActionDialog(Strings.INVITE_TITLE, domain, Strings.INVITE_BODY, onDismiss) {
        DialogAction(Strings.INVITE_ACCEPT, "get-profile", onClick = accept)
    }
}

@Composable
private fun ActionDialog(title: String, name: String?, message: String, onDismiss: () -> Unit, actions: @Composable () -> Unit) {
    Dialog(onDismissRequest = onDismiss) {
        Surface(Modifier.widthIn(max = 360.dp), shape = MaterialTheme.shapes.extraLarge) {
            Column(
                Modifier.verticalScroll(rememberScrollState()).padding(top = 22.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    title,
                    Modifier.padding(horizontal = 18.dp),
                    style = MaterialTheme.typography.titleMedium,
                    textAlign = TextAlign.Center,
                )
                if (name != null) {
                    Text(
                        name,
                        Modifier.padding(start = 18.dp, end = 18.dp, top = 6.dp),
                        style = MaterialTheme.typography.titleSmall,
                        textAlign = TextAlign.Center,
                    )
                }
                Text(
                    message,
                    Modifier.padding(start = 20.dp, end = 20.dp, top = 8.dp, bottom = 18.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Center,
                )
                actions()
                DialogAction(Strings.CANCEL, "cancel", emphasized = true, onClick = onDismiss)
            }
        }
    }
}

@Composable
private fun DialogAction(label: String, tag: String, destructive: Boolean = false, emphasized: Boolean = false, onClick: () -> Unit) {
    HorizontalDivider(thickness = 0.5.dp)
    Box(
        Modifier.fillMaxWidth().heightIn(min = 50.dp).testTag(tag)
            .clickable(role = Role.Button, onClick = onClick).padding(horizontal = 16.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        val colors = MaterialTheme.colorScheme
        Text(
            label,
            color = if (destructive) colors.error else colors.primary,
            textAlign = TextAlign.Center,
            style = if (emphasized) MaterialTheme.typography.titleMedium else MaterialTheme.typography.bodyLarge,
        )
    }
}

@Composable
private fun ProfileStatus(controller: AppController, name: String, id: String, state: TunnelState) {
    val (color, status) = statusOf(state, name)
    val mine = state.isActive && state.tunnelName == name
    var stats by remember(id, mine) { mutableStateOf(TunnelStats.EMPTY) }
    var now by remember { mutableLongStateOf(controller.platform.nowMillis()) }
    LaunchedEffect(id, mine) {
        while (mine) {
            stats = controller.stats()
            now = controller.platform.nowMillis()
            delay(1000)
        }
    }
    ListGroup {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 10.dp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            ProfileIcon(color)
            Text(
                status,
                modifier = Modifier.weight(1f).padding(horizontal = 12.dp),
                style = MaterialTheme.typography.titleMedium,
                color = if (color == StatusColors.error) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
            )
            TrafficSwitch(name, mine, "detail-switch") { controller.setTunnelEnabled(id, it) }
        }
        if (mine) {
            if (state is TunnelState.Up && !state.dnsApplied) {
                Text(
                    Strings.DNS_EXPOSED,
                    Modifier.padding(start = 16.dp, end = 16.dp, bottom = 12.dp).testTag("dns-exposed"),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            GroupDivider()
            Row {
                Box(Modifier.weight(1f)) { InfoRow(Strings.RECEIVED, formatBytes(stats.rxBytes)) }
                Box(Modifier.weight(1f)) { InfoRow(Strings.SENT, formatBytes(stats.txBytes)) }
            }
            GroupDivider()
            stats.transport?.let { InfoRow(Strings.TRANSPORT, transportLabel(it)) }
            stats.endpoint?.let { InfoRow(Strings.ENDPOINT_NOW, it) }
            InfoRow(Strings.LAST_HANDSHAKE, formatAgo(stats.lastHandshakeMs, now))
        }
    }
}

@Composable
private fun ProfileSections(controller: AppController, id: String, profile: ProfileView, wifiEntries: List<String>) {
    SectionHeader(Strings.SECTION_INTERFACE)
    ListGroup {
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
    }

    SectionHeader(Strings.SECTION_SERVER)
    ListGroup {
        InfoRow(Strings.SERVER_KEY, profile.serverKey, monospace = true)
        profile.serverPqKey?.let { InfoRow(Strings.SERVER_PQ_KEY, shortKey(it), monospace = true) }
        InfoRow(Strings.PQ_PROTECTION, pqLabel(profile))
        profile.endpoint?.let { InfoRow(Strings.UDP_ENDPOINT, it) }
        profile.httpsEndpoint?.let { InfoRow(Strings.HTTPS_ENDPOINT, it) }
        InfoRow(Strings.TRANSPORT, transportModeLabel(profile.transport))
        InfoRow(Strings.ALLOWED_IPS, profile.allowedIps.joinToString(", "))
        InfoRow(Strings.KEEPALIVE, profile.keepalive?.toString() ?: Strings.DEFAULT)
        InfoRow(Strings.PSK, if (profile.hasPsk) Strings.PSK_SET else Strings.PSK_NONE)
    }

    val traits = controller.platform.traits
    SectionHeader(Strings.SECTION_AUTO)
    ListGroup {
        HintText(Strings.WIFI_FOR_TUNNEL)
        EntryListEditor(
            entries = wifiEntries,
            onChange = { controller.setWifiEntries(id, it) },
            placeholder = Strings.autoEntry(traits),
        )
        HintText(Strings.wifiForTunnelHint(traits))
    }

    if (traits.supportsSplitTunneling) {
        SectionHeader(Strings.SECTION_APPS)
        val apps = when {
            profile.includedApps.isNotEmpty() -> "${Strings.APPS_ONLY}: ${profile.includedApps.size}"
            profile.excludedApps.isNotEmpty() -> "${Strings.APPS_EXCEPT}: ${profile.excludedApps.size}"
            else -> Strings.APPS_ALL
        }
        ListGroup {
            Row(
                Modifier.fillMaxWidth().clickable { controller.open(Screen.SplitTunnel(id)) }
                    .heightIn(min = 52.dp).padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(apps, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                Text(Strings.EDIT, Modifier.padding(start = 8.dp), color = MaterialTheme.colorScheme.primary)
            }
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
