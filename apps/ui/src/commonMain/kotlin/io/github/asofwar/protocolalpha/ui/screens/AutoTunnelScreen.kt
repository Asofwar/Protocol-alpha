package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberSliderState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.AutoTunnelPrefs
import io.github.asofwar.protocolalpha.ui.Choice
import io.github.asofwar.protocolalpha.ui.ChoiceRow
import io.github.asofwar.protocolalpha.ui.EntryListEditor
import io.github.asofwar.protocolalpha.ui.HintText
import io.github.asofwar.protocolalpha.ui.ScreenFrame
import io.github.asofwar.protocolalpha.ui.SectionHeader
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.SwitchRow
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import io.github.asofwar.protocolalpha.ui.WifiAccess
import kotlin.math.roundToInt

/** Auto-tunneling rules, as in WG Tunnel's auto-tunneling screen. */
@Composable
fun AutoTunnelScreen(controller: AppController) {
    val settings by controller.settings.collectAsState()
    val tunnels by controller.tunnels.collectAsState()
    val wifiAccess by controller.platform.wifiAccess.collectAsState()
    val currentWifi by controller.platform.currentWifiName.collectAsState()
    val traits = controller.platform.traits
    val prefs = settings.autoTunnel
    val update: ((AutoTunnelPrefs) -> AutoTunnelPrefs) -> Unit = controller::updateAutoTunnel

    ScreenFrame(title = Strings.TAB_AUTO) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
            SwitchRow(
                title = Strings.AUTO_ENABLE,
                subtitle = Strings.AUTO_ENABLE_HINT,
                checked = prefs.enabled,
                onChange = { on -> update { it.copy(enabled = on) } },
                tag = "auto-enabled",
            )
            if (wifiAccess == WifiAccess.NEEDS_PERMISSION) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text(Strings.AUTO_WIFI_PERMISSION, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(16.dp))
                    TextButton(onClick = { controller.platform.requestWifiAccess() }, modifier = Modifier.padding(start = 8.dp, bottom = 4.dp)) {
                        Text(Strings.AUTO_GRANT)
                    }
                }
            }
            HorizontalDivider()

            SectionHeader(Strings.AUTO_NETWORKS)
            SwitchRow(Strings.AUTO_ON_WIFI, prefs.onWifi, { on -> update { it.copy(onWifi = on) } }, enabled = prefs.enabled)
            if (traits.hasMobileData) {
                SwitchRow(Strings.AUTO_ON_MOBILE, prefs.onMobile, { on -> update { it.copy(onMobile = on) } }, enabled = prefs.enabled)
            }
            SwitchRow(Strings.AUTO_ON_ETHERNET, prefs.onEthernet, { on -> update { it.copy(onEthernet = on) } }, enabled = prefs.enabled)

            SectionHeader(Strings.AUTO_TRUSTED)
            val wifiName = currentWifi
            val addCurrent: (@Composable () -> Unit)? =
                if (wifiName != null && wifiName !in prefs.trustedWifi) {
                    {
                        TextButton(onClick = { update { it.copy(trustedWifi = it.trustedWifi + wifiName) } }) {
                            Text("${Strings.AUTO_ADD_CURRENT}: $wifiName")
                        }
                    }
                } else {
                    null
                }
            HintText(Strings.AUTO_TRUSTED_HINT)
            EntryListEditor(
                entries = prefs.trustedWifi,
                onChange = { list -> update { it.copy(trustedWifi = list) } },
                placeholder = Strings.AUTO_ENTRY,
                extraAction = addCurrent,
            )
            SwitchRow(
                Strings.AUTO_WILDCARDS,
                prefs.useWildcards,
                { on -> update { it.copy(useWildcards = on) } },
                subtitle = Strings.AUTO_WILDCARDS_HINT,
            )
            HorizontalDivider()

            SectionHeader(Strings.AUTO_TUNNELS)
            TunnelChoice(Strings.AUTO_DEFAULT_TUNNEL, prefs.defaultTunnel, tunnels, Strings.AUTO_FIRST_TUNNEL) { id ->
                update { it.copy(defaultTunnel = id) }
            }
            TunnelChoice(Strings.AUTO_WIFI_TUNNEL, prefs.wifiTunnel, tunnels, Strings.AUTO_AS_DEFAULT) { id ->
                update { it.copy(wifiTunnel = id) }
            }
            if (traits.hasMobileData) {
                TunnelChoice(Strings.AUTO_MOBILE_TUNNEL, prefs.mobileTunnel, tunnels, Strings.AUTO_AS_DEFAULT) { id ->
                    update { it.copy(mobileTunnel = id) }
                }
            }
            TunnelChoice(Strings.AUTO_ETHERNET_TUNNEL, prefs.ethernetTunnel, tunnels, Strings.AUTO_AS_DEFAULT) { id ->
                update { it.copy(ethernetTunnel = id) }
            }
            HorizontalDivider()

            SectionHeader(Strings.AUTO_BEHAVIOUR)
            SwitchRow(Strings.AUTO_STOP_NO_NETWORK, prefs.stopOnNoNetwork, { on -> update { it.copy(stopOnNoNetwork = on) } })
            if (traits.reportsCaptivePortal) {
                SwitchRow(Strings.AUTO_STOP_PORTAL, prefs.stopOnCaptivePortal, { on -> update { it.copy(stopOnCaptivePortal = on) } })
            }
            if (traits.hasMobileData) {
                SwitchRow(
                    Strings.AUTO_UNUSABLE_WIFI,
                    prefs.treatUnusableWifiAsMobile,
                    { on -> update { it.copy(treatUnusableWifiAsMobile = on) } },
                )
            }
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(Strings.AUTO_STOP_DELAY, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                Text("${prefs.wifiStopDelaySeconds} ${Strings.SECONDS}", style = MaterialTheme.typography.bodyLarge)
            }
            // Steps of 5 s from 0 to 60 s. The stored setting drives the slider.
            val delayState = rememberSliderState(steps = 11, trackRange = 0f..60f)
            delayState.value = prefs.wifiStopDelaySeconds.toFloat()
            Slider(
                state = delayState,
                onValueChange = { v -> update { it.copy(wifiStopDelaySeconds = v.roundToInt()) } },
                modifier = Modifier.padding(horizontal = 16.dp),
            )
        }
    }
}

@Composable
private fun TunnelChoice(
    title: String,
    current: String?,
    tunnels: List<TunnelEntry>,
    noneLabel: String,
    onChange: (String?) -> Unit,
) {
    val choices = listOf(Choice<String?>(null, noneLabel)) + tunnels.map { Choice<String?>(it.id, it.name) }
    ChoiceRow(title, current.takeIf { id -> tunnels.any { it.id == id } }, choices, onChange)
}
