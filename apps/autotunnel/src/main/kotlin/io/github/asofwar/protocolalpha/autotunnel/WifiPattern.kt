package io.github.asofwar.protocolalpha.autotunnel

/**
 * One Wi-Fi rule entry: a network name (SSID) or an access point address (BSSID).
 *
 * Without wildcards the entry matches only the exact name or address. With
 * wildcards enabled:
 * - `*` matches any run of characters, `?` matches exactly one character;
 * - a leading `!` marks a blacklist entry: a matching network is untrusted;
 * - a backslash makes the next character literal (`\*`, `\?`, `\!`, `\\`).
 *
 * An entry is an address (BSSID) when it looks like one: six pairs of hex digits
 * separated by colons, or, with wildcards, only hex digits, colons, `*` and `?`
 * with at least two colons (for example `aa:bb:cc:*`). Addresses compare without
 * regard to case; names compare exactly, as Wi-Fi names are case-sensitive.
 */
class WifiPattern private constructor(
    /** The entry as the user typed it. */
    val raw: String,
    /** The entry starts with `!` (only with wildcards). */
    val negated: Boolean,
    /** The entry matches a BSSID rather than an SSID. */
    val isBssid: Boolean,
    /** The entry contains an unescaped `*` or `?`. */
    val hasWildcards: Boolean,
    private val tokens: List<Token>,
) {
    /**
     * Length used to rank wildcard matches: a longer pattern is more specific
     * (`Office-5G*` beats `Office*`). The `!` marker does not count.
     */
    val specificity: Int get() = tokens.size

    /** Returns true if this entry (ignoring [negated]) matches the given network. */
    fun matches(ssid: String?, bssid: String?): Boolean {
        val subject = if (isBssid) bssid?.lowercase() else ssid
        return subject != null && globMatch(tokens, subject)
    }

    /** True if the entry matches exactly, without wildcards. */
    fun matchesExactly(ssid: String?, bssid: String?): Boolean = !hasWildcards && matches(ssid, bssid)

    override fun toString(): String = raw

    override fun equals(other: Any?): Boolean =
        other is WifiPattern && other.raw == raw && other.tokens == tokens

    override fun hashCode(): Int = raw.hashCode()

    /** A parsed pattern element. */
    internal sealed interface Token {
        /** One literal character. */
        data class Literal(val ch: Char) : Token

        /** `?`: any single character. */
        data object AnyChar : Token

        /** `*`: any run of characters, including an empty one. */
        data object AnyRun : Token
    }

    /** Parsing of user entries. */
    companion object {
        private val EXACT_BSSID = Regex("^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
        private val WILDCARD_BSSID = Regex("^[0-9a-f:?*]+$")

        /**
         * Parses one entry. Returns null for an entry that can never match: empty,
         * or only `!` with wildcards on.
         */
        fun parse(raw: String, wildcards: Boolean): WifiPattern? {
            if (raw.isEmpty()) return null
            if (!wildcards) {
                val isBssid = EXACT_BSSID.matches(raw.lowercase())
                val text = if (isBssid) raw.lowercase() else raw
                return WifiPattern(raw, negated = false, isBssid = isBssid, hasWildcards = false, tokens = text.map { Token.Literal(it) })
            }
            val negated = raw.startsWith('!')
            val body = if (negated) raw.substring(1) else raw
            if (body.isEmpty()) return null
            val tokens = tokenize(body)
            val hasWildcards = tokens.any { it !is Token.Literal }
            val lower = body.lowercase()
            val isBssid = EXACT_BSSID.matches(lower) ||
                (WILDCARD_BSSID.matches(lower) && lower.count { it == ':' } >= 2 && !body.contains('\\'))
            val finalTokens = if (isBssid) tokens.map { if (it is Token.Literal) Token.Literal(it.ch.lowercaseChar()) else it } else tokens
            return WifiPattern(raw, negated, isBssid, hasWildcards, finalTokens)
        }

        private fun tokenize(body: String): List<Token> {
            val out = ArrayList<Token>(body.length)
            var i = 0
            while (i < body.length) {
                val c = body[i]
                when {
                    c == '\\' && i + 1 < body.length -> {
                        out.add(Token.Literal(body[i + 1]))
                        i += 2
                        continue
                    }
                    c == '*' -> {
                        // Collapse runs of `*`: they match the same strings as one.
                        if (out.lastOrNull() != Token.AnyRun) out.add(Token.AnyRun)
                    }
                    c == '?' -> out.add(Token.AnyChar)
                    else -> out.add(Token.Literal(c))
                }
                i++
            }
            return out
        }

        /**
         * Glob matching with backtracking over the last `*` only, which is linear
         * in practice and never recurses, so hostile names cannot blow the stack.
         */
        internal fun globMatch(tokens: List<Token>, s: String): Boolean {
            var t = 0
            var i = 0
            var starT = -1
            var starI = 0
            while (i < s.length) {
                val tok = tokens.getOrNull(t)
                when {
                    tok == Token.AnyRun -> {
                        starT = t
                        starI = i
                        t++
                    }
                    tok == Token.AnyChar || (tok is Token.Literal && tok.ch == s[i]) -> {
                        t++
                        i++
                    }
                    starT >= 0 -> {
                        t = starT + 1
                        starI++
                        i = starI
                    }
                    else -> return false
                }
            }
            while (t < tokens.size && tokens[t] == Token.AnyRun) t++
            return t == tokens.size
        }
    }
}

/**
 * A list of Wi-Fi entries, as used both for trusted networks and for mapping
 * networks to a tunnel.
 */
class WifiPatternList(entries: List<String>, wildcards: Boolean) {
    /** Parsed entries, in the user's order; entries that can never match are dropped. */
    val patterns: List<WifiPattern> = entries.mapNotNull { WifiPattern.parse(it.trim(), wildcards) }

    /** True if some entry is a BSSID, so changing access points changes the network. */
    val usesBssid: Boolean get() = patterns.any { it.isBssid }

    // Missing information neither establishes a match nor clears an exception.
    private fun WifiPattern.applies(ssid: String?, bssid: String?): Boolean {
        val subject = if (isBssid) bssid else ssid
        return if (subject.isNullOrEmpty()) negated else matches(ssid, bssid)
    }

    /** True if a `!` entry matches the network or cannot be checked. */
    fun blacklists(ssid: String?, bssid: String?): Boolean =
        patterns.any { it.negated && it.applies(ssid, bssid) }

    /** A positive entry must match and every exception must be ruled out. */
    fun contains(ssid: String?, bssid: String?): Boolean =
        !blacklists(ssid, bssid) && patterns.any { !it.negated && it.applies(ssid, bssid) }

    /**
     * How specifically this list names the network, or null if it does not list it.
     * Lower [Match.rank] is more specific; within a rank a higher
     * [Match.specificity] wins.
     */
    fun bestMatch(ssid: String?, bssid: String?): Match? {
        if (blacklists(ssid, bssid)) return null
        return patterns.asSequence()
            .filter { !it.negated && it.applies(ssid, bssid) }
            .map { p ->
                val rank = when {
                    p.isBssid && !p.hasWildcards -> Match.EXACT_BSSID
                    !p.isBssid && !p.hasWildcards -> Match.EXACT_SSID
                    p.isBssid -> Match.WILDCARD_BSSID
                    else -> Match.WILDCARD_SSID
                }
                Match(rank, p.specificity)
            }
            .minWithOrNull(compareBy<Match> { it.rank }.thenByDescending { it.specificity })
    }

    /** How a list matched a network; see [bestMatch]. */
    data class Match(val rank: Int, val specificity: Int) {
        /** Ranks, most specific first. */
        companion object {
            /** The exact access point address. */
            const val EXACT_BSSID = 1

            /** The exact network name. */
            const val EXACT_SSID = 2

            /** An address with wildcards. */
            const val WILDCARD_BSSID = 3

            /** A name with wildcards. */
            const val WILDCARD_SSID = 4
        }
    }
}
