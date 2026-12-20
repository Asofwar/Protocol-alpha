package io.github.asofwar.protocolalpha.app

import kotlinx.coroutines.CompletableDeferred

/**
 * One kind of activity request (a system dialog, a file picker) at a time,
 * awaited by a coroutine.
 *
 * The relay lives as long as the process, not the activity: when the activity
 * is recreated while the dialog is open (rotation), the new activity's
 * launcher gets the result and passes it to [deliver], and the coroutine that
 * asked still receives it. The relay never holds the activity itself.
 *
 * Thread-safe; the app calls it on the main thread.
 */
internal class ResultRelay<T>(
    /** What a request yields when it is refused, cancelled or cannot start. */
    private val cancelled: T,
) {
    private val lock = Any()
    private var pending: CompletableDeferred<T>? = null

    /** True while a request waits for its result. */
    val isPending: Boolean
        get() = synchronized(lock) { pending != null }

    /**
     * Starts a request with [launch] and waits for its result. [launch] returns
     * false when it could not start (no activity, no app to handle it); the
     * result is then [cancelled], as it is right away when another request of
     * this kind is still open.
     */
    suspend fun await(launch: () -> Boolean): T {
        val deferred = CompletableDeferred<T>()
        synchronized(lock) {
            if (pending != null) return cancelled
            pending = deferred
        }
        try {
            if (!launch()) return cancelled
            return deferred.await()
        } finally {
            // Also when the caller is cancelled: a late result is then dropped.
            synchronized(lock) {
                if (pending === deferred) pending = null
            }
        }
    }

    /** Hands [result] to the waiting request; false when none waits. */
    fun deliver(result: T): Boolean {
        val deferred = synchronized(lock) {
            val current = pending
            pending = null
            current
        } ?: return false
        return deferred.complete(result)
    }

    /** Ends the waiting request, if any, with the cancelled result. */
    fun cancel() {
        deliver(cancelled)
    }
}
