package io.github.asofwar.protocolalpha.desktop

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.rememberVectorPainter
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import io.github.asofwar.protocolalpha.ui.AlphaApp
import io.github.asofwar.protocolalpha.ui.AlphaTheme
import io.github.asofwar.protocolalpha.ui.Strings
import io.github.asofwar.protocolalpha.ui.ThemeMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel

/**
 * The desktop app (ROADMAP.md T-20.5): one window with the shared screens of
 * `:ui`, shown while the service of `alpha` is reachable, and a page that says
 * why not otherwise (docs/desktop-app.md).
 */
fun main() {
    val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    val client = ServiceClient(ServiceClient.connectorForThisOs(), ioScope)
    val app = DesktopApp(client, uiScope, ioScope)
    application {
        val status by client.status.collectAsState()
        val controller by app.controller.collectAsState()
        Window(
            onCloseRequest = {
                client.close()
                uiScope.cancel()
                ioScope.cancel()
                exitApplication()
            },
            title = Strings.APP_NAME,
            icon = rememberVectorPainter(AppIcon),
            state = rememberWindowState(size = DpSize(900.dp, 680.dp)),
        ) {
            LaunchedEffect(window) { app.window = window }
            LaunchedEffect(status) { if (status is ServiceStatus.Connected) app.ensureController() }
            val ready = controller
            if (status is ServiceStatus.Connected && ready != null) {
                AlphaApp(ready)
            } else {
                ServicePage(status)
            }
        }
    }
}

/** Says why the service cannot be used; the connection retries by itself. */
@Composable
private fun ServicePage(status: ServiceStatus) {
    AlphaTheme(ThemeMode.SYSTEM) {
        val colors = MaterialTheme.colorScheme
        Surface(Modifier.fillMaxSize(), color = colors.background) {
            Box(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp), contentAlignment = Alignment.Center) {
                Surface(Modifier.widthIn(max = 460.dp).fillMaxWidth(), shape = MaterialTheme.shapes.large) {
                    Column(
                        Modifier.padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(AppIcon, null, Modifier.size(56.dp), tint = Color.Unspecified)
                        Text(DesktopStrings.SERVICE_TITLE, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
                        when (status) {
                            is ServiceStatus.Unavailable -> {
                                Text(
                                    DesktopStrings.unavailable(status.reason),
                                    style = MaterialTheme.typography.bodyLarge,
                                    textAlign = TextAlign.Center,
                                )
                                Text(
                                    DesktopStrings.RETRYING,
                                    style = MaterialTheme.typography.bodyMedium,
                                    textAlign = TextAlign.Center,
                                    color = colors.onSurfaceVariant,
                                )
                                if (status.reason == Unavailability.NOT_INSTALLED) {
                                    Text(
                                        DesktopStrings.DOCS_HINT,
                                        style = MaterialTheme.typography.bodyMedium,
                                        textAlign = TextAlign.Center,
                                    )
                                }
                            }

                            else -> {
                                CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 2.dp)
                                Text(DesktopStrings.CONNECTING, style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                }
            }
        }
    }
}
