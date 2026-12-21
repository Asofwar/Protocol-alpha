package io.github.asofwar.protocolalpha.app

import android.app.KeyguardManager
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.widget.RemoteViews
import io.github.asofwar.protocolalpha.R
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/** Home-screen control. The launcher gets a label and an immutable action, never a profile. */
class TunnelWidget : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        val app = context.applicationContext as AlphaApplication
        render(app, manager, ids, snapshot(app))
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION) {
            super.onReceive(context, intent)
            return
        }
        val app = context.applicationContext as AlphaApplication
        val manager = AppWidgetManager.getInstance(app)
        val ids = manager.getAppWidgetIds(ComponentName(app, TunnelWidget::class.java))
        val widget = intent.getIntExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, AppWidgetManager.INVALID_APPWIDGET_ID)
        val target = intent.getStringExtra(TARGET)
        // A missing or mistyped boolean must not become a request to disconnect.
        val requested = intent.getBooleanExtra(ENABLE, false).takeIf { it == intent.getBooleanExtra(ENABLE, true) }
        val locked = app.getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false
        val model = snapshot(app)
        val button = model.command(widget, ids, target, requested, locked)
        if (button == null) {
            render(app, manager, ids, model)
            return
        }
        // Keep a cold process alive until Android has taken over the service.
        val pending = goAsync()
        app.scope.launch {
            try {
                val state = app.controller.tunnelState
                val before = state.value
                app.controller.setTunnelEnabled(button.id, button.enable)
                withTimeoutOrNull(5_000) { state.first { it != before } }
            } finally {
                pending.finish()
            }
        }
    }

    internal companion object {
        private const val ACTION = "io.github.asofwar.protocolalpha.WIDGET_SET"
        private const val TARGET = "target"
        private const val ENABLE = "enable"

        /** No timer, background service or periodic wakeups for the widget. */
        fun observe(app: AlphaApplication) {
            val manager = AppWidgetManager.getInstance(app) ?: return
            val provider = ComponentName(app, TunnelWidget::class.java)
            val controller = app.controller
            app.scope.launch {
                combine(controller.tunnelState, controller.tunnels, controller.settings) { state, tunnels, settings ->
                    widgetModel(state, tunnels, settings.lastTunnelId, allowed = true)
                }.distinctUntilChanged().collect {
                    val ids = manager.getAppWidgetIds(provider)
                    if (ids.isNotEmpty()) render(app, manager, ids, snapshot(app))
                }
            }
        }

        private fun snapshot(app: AlphaApplication): WidgetModel = with(app.controller) {
            widgetModel(tunnelState.value, tunnels.value, settings.value.lastTunnelId, VpnService.prepare(app) == null)
        }

        private fun render(app: AlphaApplication, manager: AppWidgetManager, ids: IntArray, model: WidgetModel) {
            val status = when (model.view.status) {
                TilePolicy.Status.UP -> R.string.tile_up
                TilePolicy.Status.CONNECTING -> R.string.tile_connecting
                TilePolicy.Status.DOWN -> R.string.tile_down
                TilePolicy.Status.ERROR -> R.string.tile_error
                null -> R.string.tile_no_tunnels
            }
            val button = model.button
            val label = when (button?.enable) {
                true -> R.string.widget_start
                false -> R.string.widget_stop
                null -> R.string.widget_open
            }
            val background = if (button?.enable == false) R.drawable.widget_connected else R.drawable.widget_button
            val open = app.openAppIntent()
            for (id in ids) {
                val click = if (button == null) open else {
                    val intent = Intent(app, TunnelWidget::class.java).setAction(ACTION)
                        .putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, id)
                        .putExtra(TARGET, button.id)
                        .putExtra(ENABLE, button.enable)
                    PendingIntent.getBroadcast(app, id, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_CANCEL_CURRENT)
                }
                val views = RemoteViews(app.packageName, R.layout.tunnel_widget).apply {
                    setTextViewText(R.id.widget_name, model.view.tunnelName ?: app.getString(R.string.app_name))
                    setTextViewText(R.id.widget_status, app.getString(status))
                    setTextViewText(R.id.widget_action, app.getString(label))
                    setInt(R.id.widget_action, "setBackgroundResource", background)
                    setOnClickPendingIntent(R.id.widget_info, open)
                    setOnClickPendingIntent(R.id.widget_action, click)
                }
                manager.updateAppWidget(id, views)
            }
        }
    }
}
