package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.Choice
import io.github.asofwar.protocolalpha.ui.ChoiceRow
import io.github.asofwar.protocolalpha.ui.GroupDivider
import io.github.asofwar.protocolalpha.ui.HintText
import io.github.asofwar.protocolalpha.ui.ListGroup
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.SectionHeader
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.SwitchRow
import io.github.asofwar.protocolalpha.ui.Symbols
import io.github.asofwar.protocolalpha.ui.ThemeMode

/** Appearance and platform-specific settings, followed by the installed app version. */
@Composable
fun SettingsScreen(controller: AppController) {
    val settings by controller.settings.collectAsState()
    val traits = controller.platform.traits
    val colors = MaterialTheme.colorScheme
    ScreenFrame(title = Strings.TAB_SETTINGS) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
            ListGroup {
                ChoiceRow(
                    Strings.THEME,
                    settings.theme,
                    listOf(
                        Choice(ThemeMode.SYSTEM, Strings.THEME_SYSTEM),
                        Choice(ThemeMode.LIGHT, Strings.THEME_LIGHT),
                        Choice(ThemeMode.DARK, Strings.THEME_DARK),
                    ),
                ) { mode -> controller.updateSettings { it.copy(theme = mode) } }
                if (traits.supportsStartOnBoot) {
                    GroupDivider()
                    SwitchRow(Strings.START_ON_BOOT, settings.startOnBoot, { on ->
                        controller.updateSettings { it.copy(startOnBoot = on) }
                    })
                }
            }
            if (traits.hasSystemVpnSettings) {
                ListGroup(Modifier.padding(top = 20.dp)) {
                    Row(
                        Modifier.fillMaxWidth().clickable(role = Role.Button) { controller.platform.openSystemVpnSettings() }
                            .heightIn(min = 54.dp).padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(Strings.SYSTEM_VPN, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                        Text(
                            Strings.OPEN,
                            Modifier.padding(start = 12.dp),
                            color = colors.primary,
                            style = MaterialTheme.typography.labelLarge,
                        )
                    }
                }
                HintText(Strings.SYSTEM_VPN_HINT, Modifier.padding(horizontal = 12.dp))
            }
            if (controller.journal != null) ListGroup(Modifier.padding(top = 20.dp)) { JournalLink(controller) }
            UpdateSection(controller)
            SectionHeader(Strings.ABOUT)
            ListGroup {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Symbols.shield,
                        null,
                        tint = colors.onPrimary,
                        modifier = Modifier.size(46.dp).background(colors.primary, MaterialTheme.shapes.medium).padding(8.dp),
                    )
                    Column(Modifier.padding(start = 12.dp)) {
                        Text(Strings.APP_NAME, style = MaterialTheme.typography.titleMedium)
                        Text(
                            "${Strings.VERSION} ${controller.platform.appVersion}",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.onSurfaceVariant,
                        )
                    }
                }
                GroupDivider()
                Text(
                    Strings.ABOUT_TEXT,
                    Modifier.padding(16.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.onSurfaceVariant,
                )
            }
        }
    }
}
