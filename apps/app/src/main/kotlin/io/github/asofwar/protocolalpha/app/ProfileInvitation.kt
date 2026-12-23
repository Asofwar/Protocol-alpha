package io.github.asofwar.protocolalpha.app

import java.net.URI
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * A one-use capability. The token is neither a display name nor part of the HTTP URL.
 * [domain] ends with a port if the panel does not use 443.
 */
internal class ProfileInvitation private constructor(
    val domain: String,
    private var secret: ByteArray?,
) {
    fun clear() {
        secret?.fill(0)
        secret = null
    }

    /** Blocking. Only called on IO after a tap confirming the full server name. */
    fun receive(
        open: (URL) -> HttpsURLConnection = { it.openConnection() as HttpsURLConnection },
    ): ProfileFile.Result {
        val bytes = checkNotNull(secret)
        secret = null
        try {
            val origin = "https://$domain"
            val connection = open(URI("$origin/claim").toURL())
            try {
                connection.connectTimeout = 8_000
                connection.readTimeout = 20_000
                connection.instanceFollowRedirects = false
                connection.useCaches = false
                connection.requestMethod = "POST"
                connection.doOutput = true
                connection.setFixedLengthStreamingMode(bytes.size)
                connection.setRequestProperty("Origin", origin)
                connection.setRequestProperty("Content-Type", "text/plain")
                connection.outputStream.use { it.write(bytes) }
                check(connection.responseCode == 200)
                val type = connection.contentType?.substringBefore(';')?.trim()
                check(type.equals("application/toml", ignoreCase = true))
                return connection.inputStream.use { ProfileFile.read(it) }
            } finally {
                connection.disconnect()
            }
        } finally {
            bytes.fill(0)
        }
    }

    companion object {
        private val label = Regex("[a-z0-9-]{1,63}")
        private val code = Regex("[A-Za-z0-9_-]{43}")
        private val port = Regex("[1-9][0-9]{3,4}")

        /** Match the panel's DNS policy and never accept an arbitrary path, system port or scheme. */
        fun parse(uri: String?, server: String?, token: String?): ProfileInvitation? {
            if (uri != "protocolalpha://profile/" || server == null) return null
            val host = server.substringBefore(':')
            if (host != server) {
                val number = server.substring(host.length + 1)
                if (!port.matches(number) || number.toInt() !in 1024..65535) return null
            }
            if (host.length !in 3..253) return null
            val parts = host.split('.')
            if (parts.size < 2 || parts.last().none { it in 'a'..'z' }) return null
            if (parts.any { !label.matches(it) || it.startsWith('-') || it.endsWith('-') }) return null
            if (token == null || !code.matches(token)) return null
            return ProfileInvitation(server, token.toByteArray(Charsets.US_ASCII))
        }
    }
}

/** Kept across rotations, never saved into an Activity bundle or exposed to Compose as text. */
internal class InvitationInbox {
    private val current = MutableStateFlow<ProfileInvitation?>(null)
    val pending: StateFlow<ProfileInvitation?> = current

    // A second intent cannot change the destination of a confirmation already on screen.
    fun offer(invitation: ProfileInvitation): Boolean {
        if (current.compareAndSet(null, invitation)) return true
        invitation.clear()
        return false
    }

    fun take(invitation: ProfileInvitation) = current.compareAndSet(invitation, null)

    fun dismiss(invitation: ProfileInvitation) {
        if (take(invitation)) invitation.clear()
    }
}
