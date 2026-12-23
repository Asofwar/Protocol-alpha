package io.github.asofwar.protocolalpha.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import io.github.asofwar.protocolalpha.ui.AppController
import io.github.asofwar.protocolalpha.ui.GroupDivider
import io.github.asofwar.protocolalpha.ui.ListGroup
import io.github.asofwar.protocolalpha.ui.SectionHeader
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.SwitchRow
import io.github.asofwar.protocolalpha.ui.Symbols
import io.github.asofwar.protocolalpha.ui.isActive

/** Says above the tunnels that there is a new version, with the button that gets it. */
@Composable
internal fun UpdateBanner(controller: AppController) {
    val info by controller.update.collectAsState()
    val tunnel by controller.tunnelState.collectAsState()
    val update = info ?: return
    val version = update.available ?: return
    // The user turned these messages off; the settings still say it.
    if (!update.canInstall && !update.automatic) return
    val colors = MaterialTheme.colorScheme
    Surface(
        Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, bottom = 12.dp).testTag("update-banner"),
        shape = MaterialTheme.shapes.large,
        color = colors.primaryContainer,
        contentColor = colors.onPrimaryContainer,
    ) {
        Row(
            Modifier.padding(start = 16.dp, end = 6.dp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                Symbols.download,
                null,
                Modifier.size(34.dp).background(colors.primary, CircleShape).padding(7.dp),
                tint = colors.onPrimary,
            )
            Column(
                Modifier.weight(1f).padding(horizontal = 12.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(Strings.updateAvailable(version), style = MaterialTheme.typography.titleSmall)
                Text(
                    update.activity() ?: update.hint(tunnel.isActive),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            GetButton(controller, update.canInstall, update.isIdle, "update-banner-get")
        }
    }
}

/** The setting for updates and what is known about the newest version. */
@Composable
internal fun UpdateSection(controller: AppController) {
    val info by controller.update.collectAsState()
    val update = info ?: return
    SectionHeader(Strings.UPDATES)
    ListGroup {
        SwitchRow(
            title = if (update.canInstall) Strings.UPDATE_AUTO else Strings.UPDATE_NOTIFY,
            subtitle = update.automaticHint(),
            checked = update.automatic,
            onChange = controller::setAutomaticUpdates,
            tag = "update-automatic",
        )
        GroupDivider()
        Row(
            Modifier.fillMaxWidth().heightIn(min = 54.dp).padding(start = 16.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                update.describe(),
                Modifier.weight(1f).padding(end = 8.dp).testTag("update-state"),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (update.available != null) {
                GetButton(controller, update.canInstall, update.isIdle, "update-get")
            } else {
                TextButton(controller::checkForUpdate, Modifier.testTag("update-check"), enabled = update.isIdle) {
                    Text(Strings.UPDATE_CHECK)
                }
            }
        }
    }
}

/** Installs the new version, or opens its page where the app cannot. */
@Composable
private fun GetButton(controller: AppController, canInstall: Boolean, enabled: Boolean, tag: String) {
    TextButton(
        onClick = if (canInstall) controller::installUpdate else controller::openUpdatePage,
        modifier = Modifier.testTag(tag),
        enabled = enabled,
    ) {
        Text(if (canInstall) Strings.UPDATE_INSTALL else Strings.UPDATE_PAGE)
    }
}
