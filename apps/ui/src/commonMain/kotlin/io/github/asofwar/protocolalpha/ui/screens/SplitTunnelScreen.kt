package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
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
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.AppInfo
import io.github.asofwar.protocolalpha.ui.FormField
import io.github.asofwar.protocolalpha.ui.GroupDivider
import io.github.asofwar.protocolalpha.ui.GroupedRow
import io.github.asofwar.protocolalpha.ui.HintText
import io.github.asofwar.protocolalpha.ui.ListGroup
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.SwitchRow
import kotlinx.coroutines.launch

/** How a tunnel splits traffic by app. */
private enum class SplitMode { ALL, ONLY, EXCEPT }

/** Choice of apps that use or bypass the tunnel (Android `VpnService`). */
@Composable
fun SplitTunnelScreen(controller: AppController, id: String) {
    var apps by remember(id) { mutableStateOf<List<AppInfo>?>(null) }
    var mode by remember(id) { mutableStateOf(SplitMode.ALL) }
    var selected by remember(id) { mutableStateOf<Set<String>>(emptySet()) }
    var selectedOnly by remember(id) { mutableStateOf(false) }
    var query by remember(id) { mutableStateOf("") }
    val scope = rememberCoroutineScope()

    LaunchedEffect(id) {
        val view = controller.describe(id)
        if (view == null) {
            // The controller has reported the read failure. Never offer to save an empty selection.
            controller.back()
            return@LaunchedEffect
        }
        mode = when {
            view.includedApps.isNotEmpty() -> SplitMode.ONLY
            view.excludedApps.isNotEmpty() -> SplitMode.EXCEPT
            else -> SplitMode.ALL
        }
        selected = (view.includedApps + view.excludedApps).toSet()
        apps = controller.platform.listApps()
    }

    val available = remember(apps) { apps.orEmpty().mapTo(mutableSetOf()) { it.packageName } }
    val missing = remember(available, selected) { (selected - available).sorted() }
    val allowSave = apps != null && when (mode) {
        SplitMode.ALL -> true
        SplitMode.ONLY, SplitMode.EXCEPT -> selected.size > missing.size
    }
    ScreenFrame(
        title = Strings.SPLIT_TITLE,
        onBack = { controller.back() },
        actions = {
            IconButton(enabled = allowSave, modifier = Modifier.testTag("save-apps"), onClick = {
                val list = selected.sorted()
                scope.launch {
                    val ok = when (mode) {
                        SplitMode.ALL -> controller.setApps(id, emptyList(), emptyList())
                        SplitMode.ONLY -> controller.setApps(id, list, emptyList())
                        SplitMode.EXCEPT -> controller.setApps(id, emptyList(), list)
                    }
                    if (ok) controller.back()
                }
            }) {
                Icon(Icons.Default.Check, contentDescription = Strings.SAVE)
            }
        },
    ) {
        val colors = MaterialTheme.colorScheme
        val modes = listOf(
            SplitMode.ALL to Strings.APPS_ALL,
            SplitMode.ONLY to Strings.APPS_ONLY,
            SplitMode.EXCEPT to Strings.APPS_EXCEPT,
        )
        val shown = remember(apps, selectedOnly, selected, missing, query) {
            val rows = missing.map { AppInfo(it, Strings.SPLIT_UNAVAILABLE) } + apps.orEmpty()
            rows.filter {
                (!selectedOnly || it.packageName in selected) && (query.isBlank() ||
                    it.label.contains(query, ignoreCase = true) || it.packageName.contains(query, ignoreCase = true))
            }
        }
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 24.dp)) {
            item {
                ListGroup {
                    Column(Modifier.selectableGroup()) {
                        modes.forEachIndexed { index, (value, label) ->
                            if (index > 0) GroupDivider()
                            val active = mode == value
                            Row(
                                Modifier.fillMaxWidth().heightIn(min = 52.dp)
                                    .selectable(active, enabled = apps != null, role = Role.RadioButton) { mode = value }
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                                if (active) {
                                    Icon(
                                        Icons.Default.Check,
                                        null,
                                        modifier = Modifier.padding(start = 8.dp),
                                        tint = colors.primary,
                                    )
                                }
                            }
                        }
                    }
                }
            }
            if (apps == null) {
                item { Box(Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator() } }
            } else if (mode != SplitMode.ALL) {
                item {
                    ListGroup(Modifier.padding(vertical = 16.dp)) {
                        SwitchRow(
                            title = Strings.SPLIT_SELECTED,
                            checked = selectedOnly,
                            enabled = selected.isNotEmpty(),
                            onChange = { selectedOnly = it },
                            subtitle = if (allowSave) {
                                "${Strings.SPLIT_COUNT} ${selected.size}"
                            } else {
                                Strings.SPLIT_REQUIRED
                            },
                            tag = "only-selected",
                        )
                        GroupDivider()
                        FormField(Strings.SPLIT_SEARCH, query, { query = it }, Modifier.fillMaxWidth().testTag("app-search"))
                        if (missing.isNotEmpty()) HintText(Strings.SPLIT_MISSING, Modifier.padding(bottom = 8.dp))
                    }
                }
                if (shown.isEmpty()) {
                    item { HintText(Strings.SPLIT_EMPTY, Modifier.padding(horizontal = 12.dp)) }
                }
                itemsIndexed(shown, key = { _, app -> app.packageName }) { index, app ->
                    val checked = app.packageName in selected
                    GroupedRow(index, shown.size, inset = 16.dp, modifier = Modifier.padding(horizontal = 16.dp)) {
                        Row(
                            Modifier.fillMaxWidth().heightIn(min = 56.dp)
                                .toggleable(checked, role = Role.Checkbox) { on ->
                                    selected = if (on) selected + app.packageName else selected - app.packageName
                                    if (selected.isEmpty()) selectedOnly = false
                                }
                                .testTag("app-${app.packageName}").padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(app.label, style = MaterialTheme.typography.bodyLarge)
                                Text(app.packageName, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                            }
                            if (checked) Icon(Icons.Default.Check, null, modifier = Modifier.padding(start = 8.dp), tint = colors.primary)
                        }
                    }
                }
            }
        }
    }
}
