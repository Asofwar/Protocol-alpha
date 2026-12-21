package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.tunnel.api.ExitChecker
import io.github.asofwar.protocolalpha.tunnel.api.ExitInfo
import io.github.asofwar.protocolalpha.ui.GroupDivider
import io.github.asofwar.protocolalpha.ui.HintText
import io.github.asofwar.protocolalpha.ui.InfoRow
import io.github.asofwar.protocolalpha.ui.ListGroup
import io.github.asofwar.protocolalpha.ui.ProfileView
import io.github.asofwar.protocolalpha.ui.SectionHeader
import io.github.asofwar.protocolalpha.ui.Strings
import kotlinx.coroutines.launch

/** Never run a trace from composition, timers or a state change. */
@Composable
internal fun ExitSection(name: String, profile: ProfileView, checker: ExitChecker) {
    val scope = rememberCoroutineScope()
    var waiting by remember { mutableStateOf(false) }
    var family by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<ExitInfo?>(null) }
    val versions = listOf(4, 6).filter { version ->
        val v6 = version == 6
        profile.addresses.any { (':' in it) == v6 } && profile.allowedIps.any { (':' in it) == v6 }
    }
    if (versions.isEmpty()) return

    SectionHeader(Strings.EXIT_TITLE)
    ListGroup {
        HintText(Strings.EXIT_HINT, Modifier.padding(top = 10.dp))
        Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp)) {
            for (version in versions) {
                val label = "IPv$version"
                TextButton(
                    modifier = Modifier.weight(1f).testTag("exit-$version"),
                    enabled = !waiting,
                    onClick = {
                        if (waiting) return@TextButton
                        waiting = true
                        result = null
                        family = label
                        scope.launch {
                            try {
                                result = checker.checkExit(name, version == 6)
                            } finally {
                                waiting = false
                            }
                        }
                    },
                ) {
                    Text(if (waiting && family == label) Strings.EXIT_WAIT else "${Strings.EXIT_CHECK} $label")
                }
            }
        }
        val info = result
        val last = family
        if (info != null && last != null) {
            GroupDivider()
            InfoRow("${info.country} · $last", info.ip, monospace = true)
            GroupDivider()
            InfoRow(Strings.EXIT_TCP, "${info.tcpMs} ${Strings.EXIT_MS}")
        } else if (last != null && !waiting) {
            Text(
                Strings.exitUnavailable(last),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 12.dp),
            )
        }
    }
}
