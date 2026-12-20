package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.Choice
import io.github.asofwar.protocolalpha.ui.ChoiceRow
import io.github.asofwar.protocolalpha.ui.HintText
import io.github.asofwar.protocolalpha.ui.InfoRow
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.SectionHeader
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.SwitchRow
import io.github.asofwar.protocolalpha.ui.ThemeMode

/** App settings: theme, start on boot, the OS VPN settings and the About section. */
@Composable
fun SettingsScreen(controller: AppController) {
    val settings by controller.settings.collectAsState()
    val traits = controller.platform.traits
    ScreenFrame(title = Strings.TAB_SETTINGS) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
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
                SwitchRow(Strings.START_ON_BOOT, settings.startOnBoot, { on -> controller.updateSettings { it.copy(startOnBoot = on) } })
            }
            if (traits.hasSystemVpnSettings) {
                HorizontalDivider()
                Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(Strings.SYSTEM_VPN, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                    TextButton(onClick = { controller.platform.openSystemVpnSettings() }) { Text(Strings.OPEN) }
                }
                HintText(Strings.SYSTEM_VPN_HINT)
            }
            HorizontalDivider(Modifier.padding(top = 8.dp))
            SectionHeader(Strings.ABOUT)
            HintText(Strings.ABOUT_TEXT)
            InfoRow(Strings.VERSION, controller.platform.appVersion)
        }
    }
}
