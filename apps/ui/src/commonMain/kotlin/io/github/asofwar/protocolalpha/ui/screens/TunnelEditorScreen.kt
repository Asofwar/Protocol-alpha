package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.tunnel.api.Padding
import io.github.asofwar.protocolalpha.tunnel.api.TransportMode
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.Choice
import io.github.asofwar.protocolalpha.ui.ChoiceRow
import io.github.asofwar.protocolalpha.ui.EditorSession
import io.github.asofwar.protocolalpha.ui.FormField
import io.github.asofwar.protocolalpha.ui.GroupDivider
import io.github.asofwar.protocolalpha.ui.HintText
import io.github.asofwar.protocolalpha.ui.InfoRow
import io.github.asofwar.protocolalpha.ui.ListGroup
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.SectionHeader
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.TunnelDraft
import io.github.asofwar.protocolalpha.ui.shortKey
import kotlinx.coroutines.launch

/**
 * Form for a new or an existing tunnel. The device's keys never appear as editable
 * text: a new tunnel gets fresh X25519 and ML-KEM-768 key pairs, and their public
 * keys are shown to pass to the server.
 */
@Composable
fun TunnelEditorScreen(controller: AppController, id: String?) {
    var session by remember(id) { mutableStateOf<EditorSession?>(null) }
    var draft by remember(id) { mutableStateOf(TunnelDraft()) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(id) {
        val opened = controller.openEditor(id)
        session = opened
        if (opened != null) draft = opened.initial
    }
    DisposableEffect(id) {
        onDispose { session?.close() }
    }

    ScreenFrame(
        title = if (id == null) Strings.NEW_TUNNEL else Strings.EDIT_TUNNEL,
        onBack = { controller.back() },
        actions = {
            IconButton(
                onClick = { session?.let { s -> scope.launch { controller.saveEditor(s, draft) } } },
                modifier = Modifier.testTag("save"),
                enabled = session != null,
            ) {
                Icon(Icons.Default.Check, contentDescription = Strings.SAVE)
            }
        },
    ) {
        val current = session
        if (current != null) {
            EditorForm(current, draft, onChange = { draft = it }, onCopy = { controller.platform.copyToClipboard(it, sensitive = false) })
        }
    }
}

@Composable
private fun EditorForm(session: EditorSession, draft: TunnelDraft, onChange: (TunnelDraft) -> Unit, onCopy: (String) -> Unit) {
    val pqPublicKey by session.pqPublicKey.collectAsState()
    val hasPsk by session.hasPsk.collectAsState()
    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
        ListGroup {
            Field(Strings.NAME, draft.name, "name") { onChange(draft.copy(name = it)) }
        }

        SectionHeader(Strings.SECTION_INTERFACE)
        DeviceKeys(session, pqPublicKey, onCopy) { onChange(draft.copy(serverPqKey = "")) }

        ListGroup(Modifier.padding(top = 16.dp)) {
            Field(Strings.ADDRESSES, draft.addresses, "addresses", Strings.COMMA_HINT) { onChange(draft.copy(addresses = it)) }
            GroupDivider()
            Field(Strings.DNS, draft.dns, "dns", Strings.COMMA_HINT) { onChange(draft.copy(dns = it)) }
            GroupDivider()
            Field(Strings.MTU, draft.mtu, "mtu", Strings.DEFAULT, numeric = true) { onChange(draft.copy(mtu = it)) }
            GroupDivider()
            ChoiceRow(
                Strings.PADDING,
                draft.padding,
                listOf<Choice<Padding?>>(
                    Choice(null, Strings.DEFAULT_CHOICE),
                    Choice(Padding.NONE, Strings.PADDING_NONE),
                    Choice(Padding.BUCKET, Strings.PADDING_BUCKET),
                    Choice(Padding.RANDOM, Strings.PADDING_RANDOM),
                ),
            ) { onChange(draft.copy(padding = it)) }
        }

        SectionHeader(Strings.SECTION_SERVER)
        ServerFields(draft, pqPublicKey != null, onChange)
        if (hasPsk) {
            ListGroup(Modifier.padding(top = 16.dp)) {
                InfoRow(Strings.PSK, Strings.PSK_SET)
                GroupDivider()
                TextButton(onClick = { session.removePsk() }, modifier = Modifier.padding(horizontal = 8.dp)) {
                    Text(Strings.REMOVE_PSK, color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
}

@Composable
private fun DeviceKeys(session: EditorSession, pqPublicKey: String?, onCopy: (String) -> Unit, onRemovePq: () -> Unit) {
    val publicKey by session.publicKey.collectAsState()
    ListGroup {
        InfoRow(Strings.PUBLIC_KEY, publicKey, monospace = true) { onCopy(publicKey) }
        if (session.id == null) HintText(Strings.NEW_KEYS_HINT)
        TextButton(onClick = { session.regenerateKeys() }, modifier = Modifier.padding(horizontal = 8.dp)) {
            Text(Strings.NEW_KEYS)
        }
        GroupDivider()
        val pqKey = pqPublicKey
        if (pqKey != null) {
            InfoRow(Strings.PQ_PUBLIC_KEY, shortKey(pqKey), monospace = true) { onCopy(pqKey) }
            HintText(Strings.PQ_KEY_HINT)
            Column(Modifier.padding(horizontal = 8.dp)) {
                TextButton(onClick = { session.generatePqKeys() }, modifier = Modifier.testTag("new-pq-keys")) {
                    Text(Strings.NEW_PQ_KEYS)
                }
                TextButton(
                    onClick = {
                        session.removePqKeys()
                        // The server's key alone is refused (SPEC.md §4.7).
                        onRemovePq()
                    },
                    modifier = Modifier.testTag("remove-pq-keys"),
                ) {
                    Text(Strings.REMOVE_PQ_KEYS, color = MaterialTheme.colorScheme.error)
                }
            }
        } else {
            HintText(Strings.PQ_OFF_HINT)
            TextButton(
                onClick = { session.generatePqKeys() },
                modifier = Modifier.padding(horizontal = 8.dp).testTag("add-pq-keys"),
            ) {
                Text(Strings.ADD_PQ_KEYS)
            }
        }
    }
}

@Composable
private fun ServerFields(draft: TunnelDraft, hasPq: Boolean, onChange: (TunnelDraft) -> Unit) {
    ListGroup {
        Field(Strings.SERVER_KEY, draft.serverKey, "server-key") { onChange(draft.copy(serverKey = it)) }
        if (hasPq) {
            GroupDivider()
            Field(Strings.SERVER_PQ_KEY, draft.serverPqKey, "server-pq-key", maxLines = 4) {
                onChange(draft.copy(serverPqKey = it))
            }
            HintText(Strings.SERVER_PQ_KEY_HINT)
        }
        GroupDivider()
        Field(Strings.UDP_ENDPOINT, draft.endpoint, "endpoint", "203.0.113.10:51820") { onChange(draft.copy(endpoint = it)) }
        Field(Strings.HTTPS_ENDPOINT, draft.httpsEndpoint, "https-endpoint", "alpha.example.com") {
            onChange(draft.copy(httpsEndpoint = it))
        }
        GroupDivider()
        ChoiceRow(
            Strings.TRANSPORT,
            draft.transport ?: TransportMode.AUTO,
            listOf(
                Choice(TransportMode.AUTO, Strings.TRANSPORT_AUTO),
                Choice(TransportMode.UDP, Strings.TRANSPORT_UDP),
                Choice(TransportMode.HTTPS, Strings.TRANSPORT_HTTPS),
            ),
        ) { mode -> onChange(draft.copy(transport = mode.takeUnless { it == TransportMode.AUTO })) }
        GroupDivider()
        Field(Strings.ALLOWED_IPS, draft.allowedIps, "allowed-ips", Strings.COMMA_HINT) { onChange(draft.copy(allowedIps = it)) }
        GroupDivider()
        Field(Strings.KEEPALIVE, draft.keepalive, "keepalive", Strings.DEFAULT, numeric = true) { onChange(draft.copy(keepalive = it)) }
    }
}

@Composable
private fun Field(
    label: String,
    value: String,
    tag: String,
    placeholder: String? = null,
    numeric: Boolean = false,
    // More than one line for a long pasted value, such as an ML-KEM key.
    maxLines: Int = 1,
    onChange: (String) -> Unit,
) {
    FormField(
        label,
        value,
        onChange,
        modifier = Modifier.fillMaxWidth().testTag("field-$tag"),
        placeholder = placeholder,
        numeric = numeric,
        maxLines = maxLines,
    )
}
