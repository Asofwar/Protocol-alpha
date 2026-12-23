package io.github.asofwar.protocolalpha.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

private class FakeTunnelMemory(override var tunnel: String? = null) : TunnelMemory

class InterruptedTunnelTest {
    private val memory = FakeTunnelMemory()

    private fun process(installing: Boolean = false) = InterruptedTunnel(memory) { installing }

    @Test
    fun theNextProcessKnowsWhatRan() {
        val old = process()
        assertNull(old.before)
        old.onRunning(null)
        old.onRunning("t1")
        assertEquals("t1", process().before)
    }

    @Test
    fun aTunnelTheUserStoppedIsForgotten() {
        process().run {
            onRunning("t1")
            onRunning(null)
        }
        assertNull(process().before)
    }

    @Test
    fun aProcessThatStartsWithoutATunnelForgetsTheOldOne() {
        memory.tunnel = "t1"
        // After a crash, say: a much later update must not start it.
        process().onRunning(null)
        assertNull(process().before)
    }

    @Test
    fun aProcessThatAndroidEndedInTheMiddleOfAnInstallationKeepsIt() {
        process().run {
            onRunning("t1")
            onInstall()
        }
        process(installing = true).onRunning(null)
        assertEquals("t1", process(installing = true).before)
        // The user took care of the tunnel in the meantime.
        process(installing = true).run {
            onRunning(null)
            onRunning("t2")
            onRunning(null)
        }
        assertNull(memory.tunnel)
    }

    @Test
    fun aNewInstallationCountsWhatRunsNow() {
        memory.tunnel = "t1"
        process(installing = true).run {
            onRunning(null)
            onInstall()
        }
        assertNull(memory.tunnel)
        process().run {
            onRunning("t2")
            onInstall()
        }
        assertEquals("t2", memory.tunnel)
    }

    @Test
    fun aTunnelThatIsUpAtOnceIsWrittenDown() {
        memory.tunnel = "t1"
        // Always-on VPN.
        process(installing = true).onRunning("t2")
        assertEquals("t2", memory.tunnel)
    }
}
