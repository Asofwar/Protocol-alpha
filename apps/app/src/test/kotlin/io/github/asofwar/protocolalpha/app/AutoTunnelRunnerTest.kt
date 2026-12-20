package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.autotunnel.AutoTunnelSettings
import io.github.asofwar.protocolalpha.autotunnel.Network
import io.github.asofwar.protocolalpha.autotunnel.NetworkKind
import io.github.asofwar.protocolalpha.autotunnel.TunnelRule
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class AutoTunnelRunnerTest {
    private val cafe = Network(NetworkKind.WIFI, ssid = "Cafe")
    private val home = Network(NetworkKind.WIFI, ssid = "Home")
    private val office = Network(NetworkKind.WIFI, ssid = "Office")
    private val mobile = Network(NetworkKind.MOBILE)

    private val settings = AutoTunnelSettings(
        enabled = true,
        trustedWifi = listOf("Home"),
        wifiStopDelayMillis = 10_000,
    )
    private val tunnels = listOf(TunnelRule("a"), TunnelRule("b", listOf("Office")))

    /** The runner on fake inputs; starts and stops move [running] as the backend would. */
    private class Rig(scope: TestScope, initial: List<Network>, settings: AutoTunnelSettings, tunnels: List<TunnelRule>, clock: (() -> Long)? = null) {
        val networks = MutableStateFlow(initial)
        val config = MutableStateFlow(AutoTunnelRunner.Config(settings, tunnels))
        val running = MutableStateFlow<String?>(null)
        val manual = MutableSharedFlow<String?>(extraBufferCapacity = 16)
        val log = mutableListOf<String>()
        var failStarts = false
        val runner = AutoTunnelRunner(
            clock = clock ?: { scope.testScheduler.currentTime },
            actions = object : AutoTunnelRunner.Actions {
                override suspend fun start(tunnelId: String): Boolean {
                    log += "start $tunnelId"
                    if (failStarts) return false
                    running.value = tunnelId
                    return true
                }

                override suspend fun stop() {
                    log += "stop"
                    running.value = null
                }
            },
        )
        val job = scope.launch { runner.run(networks, config, running, manual) }
    }

    private fun TestScope.at(millis: Long) {
        advanceTimeBy(millis - testScheduler.currentTime)
        runCurrent()
    }

    @Test
    fun startsOnAnUntrustedWifiOnceTheListIsStable() = runTest {
        val rig = Rig(this, listOf(cafe), settings, tunnels)
        at(999)
        assertEquals(emptyList(), rig.log)
        at(1_000)
        assertEquals(listOf("start a"), rig.log)
        rig.job.cancel()
    }

    @Test
    fun flappingWifiCountsOnce() = runTest {
        val rig = Rig(this, listOf(cafe), settings.copy(stopOnNoNetwork = true), tunnels)
        at(200)
        rig.networks.value = emptyList()
        at(400)
        rig.networks.value = listOf(cafe)
        at(5_000)
        // Without debouncing: start, stop on "no network", start again.
        assertEquals(listOf("start a"), rig.log)
        rig.job.cancel()
    }

    @Test
    fun trustedWifiStopsAfterTheDelay() = runTest {
        val rig = Rig(this, listOf(cafe), settings, tunnels)
        at(2_000)
        rig.networks.value = listOf(home)
        // Counted at 3 000, stop due at 13 000.
        at(12_999)
        assertEquals(listOf("start a"), rig.log)
        at(13_000)
        assertEquals(listOf("start a", "stop"), rig.log)
        rig.job.cancel()
    }

    @Test
    fun leavingTheTrustedWifiBeforeTheDelayKeepsTheTunnel() = runTest {
        val rig = Rig(this, listOf(cafe), settings, tunnels)
        at(2_000)
        rig.networks.value = listOf(home)
        at(6_000)
        rig.networks.value = listOf(cafe)
        at(60_000)
        assertEquals(listOf("start a"), rig.log)
        rig.job.cancel()
    }

    @Test
    fun timerWaitsForTheEngineClock() = runTest {
        // A clock at half the speed of the coroutine clock: delay() alone would fire early.
        val rig = Rig(this, listOf(cafe), settings, tunnels, clock = { testScheduler.currentTime / 2 })
        at(2_000)
        rig.networks.value = listOf(home)
        // Counted at 3 000 (clock 1 500): the stop is due at clock 11 500, time 23 000.
        at(22_999)
        assertEquals(listOf("start a"), rig.log)
        at(23_000)
        assertEquals(listOf("start a", "stop"), rig.log)
        rig.job.cancel()
    }

    @Test
    fun settingsBeforeTheFirstNetworksDoNotStopTheTunnel() = runTest {
        // A tunnel already runs when the service starts; "stop without network"
        // must not act on the empty list it has before the first callback.
        val rig = Rig(this, listOf(cafe), settings.copy(stopOnNoNetwork = true), tunnels)
        rig.running.value = "a"
        at(5_000)
        assertEquals(emptyList(), rig.log)
        rig.job.cancel()
    }

    @Test
    fun manualStopHoldsUntilTheNetworkChanges() = runTest {
        val rig = Rig(this, listOf(cafe), settings, tunnels)
        at(2_000)
        assertEquals(listOf("start a"), rig.log)
        rig.running.value = null
        rig.manual.tryEmit(null)
        at(3_000)
        // Same network, new settings: still the user's choice.
        rig.config.value = AutoTunnelRunner.Config(settings.copy(stopOnCaptivePortal = false), tunnels)
        at(6_000)
        assertEquals(listOf("start a"), rig.log)
        assertTrue(rig.runner.controller.overridden)
        // A different network ends the override; Office has its own tunnel.
        rig.networks.value = listOf(office)
        at(8_000)
        assertEquals(listOf("start a", "start b"), rig.log)
        rig.job.cancel()
    }

    @Test
    fun manualToggleBeforeTheFirstNetworksWins() = runTest {
        val rig = Rig(this, listOf(cafe), settings, tunnels)
        // The runner subscribes, then the user stops by hand within the first second.
        runCurrent()
        rig.manual.tryEmit(null)
        at(5_000)
        assertEquals(emptyList(), rig.log)
        assertTrue(rig.runner.controller.overridden)
        rig.job.cancel()
    }

    @Test
    fun failedStartIsTriedAgainOnTheNextEvent() = runTest {
        val rig = Rig(this, listOf(cafe), settings, tunnels)
        rig.failStarts = true
        at(2_000)
        assertEquals(listOf("start a"), rig.log)
        rig.failStarts = false
        rig.networks.value = listOf(cafe, mobile)
        at(4_000)
        assertEquals(listOf("start a", "start a"), rig.log)
        rig.job.cancel()
    }

    @Test
    fun turnedOffStartsAndStopsNothing() = runTest {
        val rig = Rig(this, listOf(cafe), settings.copy(enabled = false), tunnels)
        at(2_000)
        rig.networks.value = listOf(home)
        at(30_000)
        assertEquals(emptyList(), rig.log)
        rig.job.cancel()
    }
}
