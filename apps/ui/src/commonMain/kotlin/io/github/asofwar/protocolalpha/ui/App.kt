package io.github.asofwar.protocolalpha.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import io.github.asofwar.protocolalpha.ui.screens.AutoTunnelScreen
import io.github.asofwar.protocolalpha.ui.screens.SettingsScreen
import io.github.asofwar.protocolalpha.ui.screens.SplitTunnelScreen
import io.github.asofwar.protocolalpha.ui.screens.TunnelDetailScreen
import io.github.asofwar.protocolalpha.ui.screens.TunnelEditorScreen
import io.github.asofwar.protocolalpha.ui.screens.TunnelListScreen

/**
 * Root of the shared interface: theme, bottom bar for the tabs, snackbar for
 * [AppController.messages] and the current screen of [AppController.backStack].
 * The Android activity and the desktop window both show just this.
 */
@Composable
fun AlphaApp(controller: AppController) {
    val settings by controller.settings.collectAsState()
    val stack by controller.backStack.collectAsState()
    val screen = stack.last()
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(controller) {
        controller.messages.collect { snackbar.showSnackbar(it) }
    }
    AlphaTheme(settings.theme) {
        Scaffold(
            contentWindowInsets = WindowInsets(0, 0, 0, 0),
            snackbarHost = { SnackbarHost(snackbar) },
            bottomBar = { if (screen.isTab) BottomBar(screen, controller::selectTab) },
        ) { padding ->
            Box(Modifier.fillMaxSize().padding(padding)) {
                when (screen) {
                    Screen.Tunnels -> TunnelListScreen(controller)
                    Screen.AutoTunnel -> AutoTunnelScreen(controller)
                    Screen.Settings -> SettingsScreen(controller)
                    is Screen.TunnelDetail -> TunnelDetailScreen(controller, screen.id)
                    is Screen.TunnelEditor -> TunnelEditorScreen(controller, screen.id)
                    is Screen.SplitTunnel -> SplitTunnelScreen(controller, screen.id)
                }
            }
        }
    }
}

@Composable
private fun BottomBar(current: Screen, onSelect: (Screen) -> Unit) {
    NavigationBar {
        NavigationBarItem(
            selected = current == Screen.Tunnels,
            onClick = { onSelect(Screen.Tunnels) },
            icon = { Icon(Icons.AutoMirrored.Filled.List, contentDescription = null) },
            label = { Text(Strings.TAB_TUNNELS) },
            modifier = Modifier.testTag("tab-tunnels"),
        )
        NavigationBarItem(
            selected = current == Screen.AutoTunnel,
            onClick = { onSelect(Screen.AutoTunnel) },
            icon = { Icon(Icons.Default.Refresh, contentDescription = null) },
            label = { Text(Strings.TAB_AUTO) },
            modifier = Modifier.testTag("tab-auto"),
        )
        NavigationBarItem(
            selected = current == Screen.Settings,
            onClick = { onSelect(Screen.Settings) },
            icon = { Icon(Icons.Default.Settings, contentDescription = null) },
            label = { Text(Strings.TAB_SETTINGS) },
            modifier = Modifier.testTag("tab-settings"),
        )
    }
}

/**
 * Screen frame: top bar with an optional back button and [actions], then
 * [content]. Screens use this instead of a nested Scaffold, so system insets are
 * applied once.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScreenFrame(
    title: String,
    onBack: (() -> Unit)? = null,
    actions: @Composable () -> Unit = {},
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text(title) },
            navigationIcon = {
                if (onBack != null) {
                    IconButton(onClick = onBack, modifier = Modifier.testTag("back")) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = Strings.BACK)
                    }
                }
            },
            actions = { actions() },
        )
        content()
    }
}
