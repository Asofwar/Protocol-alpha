package io.github.asofwar.protocolalpha.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.asofwar.protocolalpha.ui.screens.AutoTunnelScreen
import io.github.asofwar.protocolalpha.ui.screens.JournalScreen
import io.github.asofwar.protocolalpha.ui.screens.SettingsScreen
import io.github.asofwar.protocolalpha.ui.screens.SplitTunnelScreen
import io.github.asofwar.protocolalpha.ui.screens.TunnelDetailScreen
import io.github.asofwar.protocolalpha.ui.screens.TunnelEditorScreen
import io.github.asofwar.protocolalpha.ui.screens.TunnelListScreen

private data class Tab(val screen: Screen, val label: String, val icon: ImageVector, val tag: String)

private val sections = listOf(
    Tab(Screen.Tunnels, Strings.TAB_TUNNELS, Symbols.shield, "tab-tunnels"),
    Tab(Screen.AutoTunnel, Strings.TAB_AUTO, Symbols.automatic, "tab-auto"),
    Tab(Screen.Settings, Strings.TAB_SETTINGS, Icons.Default.Settings, "tab-settings"),
)

/** The shared app keeps one content subtree when a window crosses the navigation breakpoint. */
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
        Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            BoxWithConstraints(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
                val wide = maxWidth >= 760.dp
                Row(Modifier.fillMaxSize()) {
                    if (wide && (screen.isTab || screen is Screen.TunnelDetail)) {
                        Sidebar(if (screen.isTab) screen else Screen.Tunnels, controller::selectTab)
                    }
                    Scaffold(
                        contentWindowInsets = WindowInsets(0, 0, 0, 0),
                        snackbarHost = { SnackbarHost(snackbar) },
                        bottomBar = {
                            if (!wide && screen.isTab) BottomBar(screen, controller::selectTab)
                        },
                        modifier = Modifier.weight(1f),
                    ) { padding ->
                        Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.TopCenter) {
                            Box(Modifier.widthIn(max = 760.dp).fillMaxSize()) {
                                when (screen) {
                                    Screen.Tunnels -> TunnelListScreen(controller)
                                    Screen.AutoTunnel -> AutoTunnelScreen(controller)
                                    Screen.Settings -> SettingsScreen(controller)
                                    is Screen.TunnelDetail -> TunnelDetailScreen(controller, screen.id)
                                    is Screen.TunnelEditor -> TunnelEditorScreen(controller, screen.id)
                                    is Screen.SplitTunnel -> SplitTunnelScreen(controller, screen.id)
                                    Screen.Journal, Screen.Diagnostics -> controller.journal?.let {
                                        JournalScreen(controller, it, diagnostics = screen == Screen.Diagnostics)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun Sidebar(current: Screen, onSelect: (Screen) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Column(
        Modifier.width(232.dp).fillMaxHeight().background(colors.surfaceContainerLow)
            .verticalScroll(rememberScrollState()).padding(horizontal = 12.dp, vertical = 24.dp)
            .testTag("sidebar"),
    ) {
        Row(Modifier.padding(start = 10.dp, bottom = 24.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(
                Symbols.shield,
                null,
                tint = colors.onPrimary,
                modifier = Modifier.size(36.dp).background(colors.primary, MaterialTheme.shapes.small).padding(6.dp),
            )
            Spacer(Modifier.width(10.dp))
            Text(Strings.APP_NAME, style = MaterialTheme.typography.titleMedium)
        }
        Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            sections.forEach { tab ->
                val active = tab.screen == current
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(MaterialTheme.shapes.medium)
                        .background(if (active) colors.primaryContainer else Color.Transparent)
                        .selectable(active, role = Role.Tab) { onSelect(tab.screen) }
                        .testTag(tab.tag).padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(tab.icon, null, Modifier.size(23.dp), tint = colors.primary)
                    Spacer(Modifier.width(12.dp))
                    Text(
                        tab.label,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (active) colors.onPrimaryContainer else colors.onSurface,
                    )
                }
            }
        }
    }
    VerticalDivider(thickness = 0.5.dp)
}

@Composable
private fun BottomBar(current: Screen, onSelect: (Screen) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Box(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp), contentAlignment = Alignment.Center) {
        Surface(
            modifier = Modifier.widthIn(max = 430.dp).fillMaxWidth().testTag("bottom-tabs"),
            shape = RoundedCornerShape(36.dp),
            shadowElevation = 6.dp,
        ) {
            Row(Modifier.selectableGroup().padding(5.dp), verticalAlignment = Alignment.CenterVertically) {
                sections.forEach { tab ->
                    val active = tab.screen == current
                    val tint = if (active) colors.primary else colors.onSurfaceVariant
                    Column(
                        Modifier.weight(if (tab.screen == Screen.AutoTunnel) 1.35f else 1f)
                            .heightIn(min = 56.dp).clip(RoundedCornerShape(29.dp))
                            .background(if (active) colors.surfaceContainer else Color.Transparent)
                            .selectable(active, role = Role.Tab) { onSelect(tab.screen) }
                            .testTag(tab.tag).padding(vertical = 5.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp, Alignment.CenterVertically),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(tab.icon, null, Modifier.size(24.dp), tint = tint)
                        Text(tab.label, style = MaterialTheme.typography.labelSmall, color = tint, textAlign = TextAlign.Center)
                    }
                }
            }
        }
    }
}

/** Use a null [title] when the full heading scrolls with the profile below the back toolbar. */
@Composable
fun ScreenFrame(
    title: String?,
    onBack: (() -> Unit)? = null,
    actions: @Composable () -> Unit = {},
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth()
                .padding(
                    start = if (onBack == null) 20.dp else 4.dp,
                    end = 12.dp,
                    top = if (onBack == null) 18.dp else 5.dp,
                    bottom = if (onBack == null) 16.dp else 8.dp,
                )
                .heightIn(min = 48.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (title == null && onBack != null) {
                Box(Modifier.weight(1f)) {
                    TextButton(onClick = onBack, modifier = Modifier.testTag("back")) {
                        Icon(Symbols.back, null)
                        Text(Strings.BACK, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            } else if (title != null) {
                if (onBack != null) {
                    IconButton(onClick = onBack, modifier = Modifier.testTag("back")) {
                        Icon(Symbols.back, contentDescription = Strings.BACK, tint = colors.primary)
                    }
                }
                val style = if (onBack == null) MaterialTheme.typography.headlineLarge else MaterialTheme.typography.titleMedium
                Text(
                    title,
                    modifier = Modifier.weight(1f).semantics { heading() },
                    style = style,
                    autoSize = TextAutoSize.StepBased(
                        minFontSize = if (onBack == null) 20.sp else 14.sp,
                        maxFontSize = style.fontSize,
                        stepSize = 1.sp,
                    ),
                    maxLines = if (onBack == null) 1 else 2,
                    overflow = TextOverflow.Ellipsis,
                    color = colors.onBackground,
                )
            }
            CompositionLocalProvider(LocalContentColor provides colors.primary) { actions() }
        }
        content()
    }
}
