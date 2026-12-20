package io.github.asofwar.protocolalpha.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest

class ResultRelayTest {
    @Test
    fun deliversTheResultToTheWaitingRequest() = runTest {
        val relay = ResultRelay<String?>(null)
        var launches = 0
        val request = async { relay.await { launches++; true } }
        testScheduler.runCurrent()
        assertTrue(relay.isPending)
        assertEquals(1, launches)
        assertTrue(relay.deliver("content://picked"))
        assertEquals("content://picked", request.await())
        assertFalse(relay.isPending)
    }

    @Test
    fun aResultAfterRecreationStillReachesTheRequest() = runTest {
        // The old activity launched, the new one's launcher delivers: the relay
        // only knows the request, not the activity.
        val relay = ResultRelay(false)
        val request = async { relay.await { true } }
        testScheduler.runCurrent()
        relay.deliver(true)
        assertTrue(request.await())
    }

    @Test
    fun aSecondRequestWhileOneIsOpenIsCancelledWithoutLaunching() = runTest {
        val relay = ResultRelay<String?>(null)
        val first = async { relay.await { true } }
        testScheduler.runCurrent()
        var launchedAgain = false
        assertNull(relay.await { launchedAgain = true; true })
        assertFalse(launchedAgain)
        relay.deliver("first")
        assertEquals("first", first.await())
    }

    @Test
    fun aRequestThatCannotStartIsCancelledAndFreesTheRelay() = runTest {
        val relay = ResultRelay(false)
        assertFalse(relay.await { false })
        assertFalse(relay.isPending)
        // The next request starts normally.
        val next = async { relay.await { true } }
        testScheduler.runCurrent()
        relay.deliver(true)
        assertTrue(next.await())
    }

    @Test
    fun aThrowingLaunchFreesTheRelay() = runTest {
        val relay = ResultRelay(false)
        val failure = runCatching { relay.await { throw IllegalStateException("no activity") } }
        assertTrue(failure.exceptionOrNull() is IllegalStateException)
        assertFalse(relay.isPending)
    }

    @Test
    fun cancelEndsTheWaitingRequestWithTheCancelledResult() = runTest {
        val relay = ResultRelay<String?>(null)
        val request = async { relay.await { true } }
        testScheduler.runCurrent()
        relay.cancel()
        assertNull(request.await())
        assertFalse(relay.isPending)
    }

    @Test
    fun aResultWithoutARequestIsDropped() {
        val relay = ResultRelay(false)
        assertFalse(relay.deliver(true))
        relay.cancel()
        assertFalse(relay.isPending)
    }

    @Test
    fun aCancelledCallerFreesTheRelayAndALateResultIsDropped() = runTest {
        val relay = ResultRelay<String?>(null)
        val request = async { relay.await { true } }
        testScheduler.runCurrent()
        request.cancel()
        testScheduler.runCurrent()
        assertFalse(relay.isPending)
        assertFalse(relay.deliver("late"))
    }
}
