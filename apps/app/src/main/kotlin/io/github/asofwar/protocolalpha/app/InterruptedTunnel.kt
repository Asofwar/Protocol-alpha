package io.github.asofwar.protocolalpha.app

/** Where [InterruptedTunnel] keeps what the next process needs. */
internal interface TunnelMemory {
    /** Id of the tunnel that is up or starts. */
    var tunnel: String?
}

/**
 * Knows which tunnel an update of the app interrupts: it writes down what
 * runs, and after the update [BootReceiver] brings [before] back.
 */
internal class InterruptedTunnel(
    private val memory: TunnelMemory,
    /** Android still has an installation of this app that has not ended. */
    isInstalling: () -> Boolean,
) {
    /** Id of the tunnel that was up when the previous process ended. */
    val before: String? = memory.tunnel

    // Android 11 ends the process when the user allows it to install apps,
    // and that happens in the middle of the first update. The tunnel is down
    // then, but not because the user wanted it so.
    private var isHeld = before != null && isInstalling()
    private var running: String? = null

    /** Tunnel [id] is up or starts; null when none is. */
    fun onRunning(id: String?) {
        running = id
        if (id == null && isHeld) return
        isHeld = false
        memory.tunnel = id
    }

    /** An installation begins: what runs now is what it interrupts. */
    fun onInstall() {
        isHeld = false
        memory.tunnel = running
    }
}
