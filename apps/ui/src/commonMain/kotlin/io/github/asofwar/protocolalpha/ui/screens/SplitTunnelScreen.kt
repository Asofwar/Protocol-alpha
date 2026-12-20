package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.AppInfo
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.Strings
import kotlinx.coroutines.launch

/** How a tunnel splits traffic by app. */
private enum class SplitMode { ALL, ONLY, EXCEPT }

/** Choice of apps that use or bypass the tunnel (Android `VpnService`). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SplitTunnelScreen(controller: AppController, id: String) {
    var apps by remember { mutableStateOf<List<AppInfo>>(emptyList()) }
    var mode by remember(id) { mutableStateOf(SplitMode.ALL) }
    var selected by remember(id) { mutableStateOf<Set<String>>(emptySet()) }
    var query by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()

    LaunchedEffect(id) {
        val view = controller.describe(id)
        if (view != null) {
            mode = when {
                view.includedApps.isNotEmpty() -> SplitMode.ONLY
                view.excludedApps.isNotEmpty() -> SplitMode.EXCEPT
                else -> SplitMode.ALL
            }
            selected = (view.includedApps + view.excludedApps).toSet()
        }
        apps = controller.platform.listApps()
    }

    ScreenFrame(
        title = Strings.SPLIT_TITLE,
        onBack = { controller.back() },
        actions = {
            IconButton(onClick = {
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
        Column(Modifier.fillMaxSize()) {
            FlowRow(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(
                    SplitMode.ALL to Strings.APPS_ALL,
                    SplitMode.ONLY to Strings.APPS_ONLY,
                    SplitMode.EXCEPT to Strings.APPS_EXCEPT,
                ).forEach { (value, label) ->
                    FilterChip(selected = mode == value, onClick = { mode = value }, label = { Text(label) })
                }
            }
            if (mode != SplitMode.ALL) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    label = { Text(Strings.SPLIT_SEARCH) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                )
                val shown = apps.filter {
                    query.isBlank() || it.label.contains(query, ignoreCase = true) || it.packageName.contains(query, ignoreCase = true)
                }
                LazyColumn(Modifier.fillMaxSize()) {
                    items(shown, key = { it.packageName }) { app ->
                        val checked = app.packageName in selected
                        Row(
                            Modifier.fillMaxWidth()
                                .clickable { selected = if (checked) selected - app.packageName else selected + app.packageName }
                                .padding(horizontal = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { on -> selected = if (on) selected + app.packageName else selected - app.packageName },
                            )
                            Column(Modifier.weight(1f)) {
                                Text(app.label, style = MaterialTheme.typography.bodyLarge)
                                Text(app.packageName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }
    }
}
