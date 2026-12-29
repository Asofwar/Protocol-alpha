package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.ui.AutoTunnelPrefs
import io.github.asofwar.protocolalpha.ui.SettingsStore
import io.github.asofwar.protocolalpha.ui.StoreError
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import io.github.asofwar.protocolalpha.ui.TunnelStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import java.io.IOException

/**
 * The tunnel that follows the network (docs/desktop-service.md): the service
 * applies the rules, also while the app is closed, and this class hands it the
 * user's settings and the profiles they may start.
 *
 * The service keeps one set of rules for the computer, but every user has
 * settings of their own. So the rules are sent only while they are on here,
 * and once more when the user turns them off: an app that merely starts does
 * not switch off the rules of someone else.
 */
class ServiceAutoTunnel(
    private val client: ServiceClient,
    private val codec: ServiceProfileCodec,
    scope: CoroutineScope,
    /** Lets a dragged slider or a few quick changes end before they are sent. */
    private val settleMillis: Long = 300,
) {
    private val control = client.control

    /** The rules of this user are, or were a moment ago, those of the service. */
    private val ours = MutableStateFlow(false)
    private val problem = MutableStateFlow<String?>(null)

    /** False for a service that cannot tell networks apart. */
    val supported: StateFlow<Boolean> =
        control.auto.map { it != null }.stateIn(scope, SharingStarted.Eagerly, false)

    /** Name of the current Wi-Fi, when known. */
    val wifiName: StateFlow<String?> =
        control.auto.map { it?.stringOrNull("ssid") }.stateIn(scope, SharingStarted.Eagerly, null)

    /** What the user should know about the rules, or null. */
    val notice: StateFlow<String?> = combine(control.auto, ours, problem) { auto, ours, problem ->
        when {
            auto == null -> DesktopStrings.AUTO_UNSUPPORTED
            problem != null -> problem
            !ours && auto.isTrue("enabled") -> DesktopStrings.AUTO_FOREIGN
            ours && auto.isTrue("held") -> DesktopStrings.AUTO_HELD
            else -> null
        }
    }.stateIn(scope, SharingStarted.Eagerly, null)

    /**
     * Keeps the service up to date with [settings] and [store] until cancelled.
     * [profileChanges] emits when a stored profile changed.
     */
    suspend fun follow(settings: SettingsStore, store: TunnelStore, profileChanges: Flow<*>) {
        combine(
            settings.settings.map { it.autoTunnel }.distinctUntilChanged(),
            store.tunnels,
            profileChanges,
            // A restarted service can accept control calls before the
            // profile store reconnects. Sending the rules needs both.
            client.status,
            supported,
        ) { prefs, tunnels, _, status, supported ->
            if (supported && status is ServiceStatus.Connected) prefs to tunnels else null
        }.collectLatest { now ->
            val (prefs, tunnels) = now ?: return@collectLatest
            if (prefs.enabled) ours.value = true
            if (!ours.value) return@collectLatest
            delay(settleMillis)
            problem.value = try {
                withContext(Dispatchers.IO) { send(prefs, tunnels, store) }
                ours.value = prefs.enabled
                null
            } catch (e: ProfileError) {
                DesktopStrings.autoFailed(e.message)
            } catch (e: StoreError) {
                DesktopStrings.autoFailed(null)
            } catch (e: IOException) {
                DesktopStrings.autoFailed((e as? ServiceCallException)?.message)
            }
        }
    }

    private suspend fun send(prefs: AutoTunnelPrefs, tunnels: List<TunnelEntry>, store: TunnelStore) {
        val items = ArrayList<ByteArray>()
        try {
            // Rules that are off need no keys.
            for (tunnel in if (prefs.enabled) startable(prefs, tunnels) else emptyList()) {
                val profile = store.load(tunnel.id)
                val toml = try {
                    codec.buildProfile(profile)
                } finally {
                    profile.wipe()
                }
                try {
                    items += objectBytes(
                        mapOf(
                            "id" to JsonPrimitive(tunnel.id),
                            "name" to JsonPrimitive(tunnel.name),
                            "wifi" to strings(tunnel.wifiEntries),
                        ),
                        mapOf("profile_b64" to toml),
                    )
                } finally {
                    toml.fill(0)
                }
            }
            val params = paramsOf(prefs)
            // A longer line would cost the connection.
            if (items.sumOf { it.size + 1 } + objectBytes(params).size > ServiceProtocol.MAX_LINE - LINE_RESERVE) {
                throw ServiceCallException(DesktopStrings.AUTO_TOO_LARGE)
            }
            // It may stop a tunnel first, so not on the connection for quick calls.
            control.call("auto_set", params, arrays = mapOf("tunnels" to items)).close()
        } finally {
            for (item in items) item.fill(0)
        }
    }

    internal companion object {
        /** Room for the id, the method and the names around the params. */
        private const val LINE_RESERVE = 256

        /**
         * The tunnels that the rules can choose, in list order: the keys of the
         * others stay where they are. The first one stands in for a missing
         * default, as in the service.
         */
        fun startable(prefs: AutoTunnelPrefs, tunnels: List<TunnelEntry>): List<TunnelEntry> {
            val chosen = setOf(prefs.defaultTunnel, prefs.wifiTunnel, prefs.ethernetTunnel)
            val first = tunnels.firstOrNull().takeIf { tunnels.none { it.id == prefs.defaultTunnel } }
            return tunnels.filter { it.id in chosen || it.wifiEntries.isNotEmpty() || it == first }
        }

        /** The settings as `AutoConfig` of the service (`service/protocol.rs`), without the tunnels. */
        fun paramsOf(prefs: AutoTunnelPrefs): Map<String, JsonElement> = mapOf(
            "enabled" to JsonPrimitive(prefs.enabled),
            "on_wifi" to JsonPrimitive(prefs.onWifi),
            "on_ethernet" to JsonPrimitive(prefs.onEthernet),
            "trusted_wifi" to strings(prefs.trustedWifi),
            "exact_wifi" to strings(prefs.exactWifi),
            "use_wildcards" to JsonPrimitive(prefs.useWildcards),
            "stop_on_no_network" to JsonPrimitive(prefs.stopOnNoNetwork),
            "wifi_stop_delay_secs" to JsonPrimitive(prefs.wifiStopDelaySeconds),
            "default_tunnel" to JsonPrimitive(prefs.defaultTunnel),
            "wifi_tunnel" to JsonPrimitive(prefs.wifiTunnel),
            "ethernet_tunnel" to JsonPrimitive(prefs.ethernetTunnel),
        )

        private fun strings(list: List<String>) = JsonArray(list.map(::JsonPrimitive))

        private fun JsonObject.isTrue(key: String) = (this[key] as? JsonPrimitive)?.booleanOrNull == true
    }
}
