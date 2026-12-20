package io.github.asofwar.protocolalpha.ui

/** Human-readable byte count: `512 Б`, `1,5 КБ`, `23,4 МБ`. */
fun formatBytes(bytes: Long): String {
    val units = listOf("Б", "КБ", "МБ", "ГБ", "ТБ")
    if (bytes < 1024) return "$bytes ${units[0]}"
    var unit = 0
    var value = bytes.toDouble()
    while (value >= 1024 && unit < units.lastIndex) {
        value /= 1024
        unit++
    }
    val tenths = (value * 10).toLong()
    return "${tenths / 10},${tenths % 10} ${units[unit]}"
}

/** How long ago [thenMillis] was, relative to [nowMillis]: `5 с назад`, `3 мин назад`. */
fun formatAgo(thenMillis: Long?, nowMillis: Long): String {
    if (thenMillis == null) return Strings.NEVER
    val seconds = ((nowMillis - thenMillis) / 1000).coerceAtLeast(0)
    return when {
        seconds < 60 -> "$seconds с назад"
        seconds < 3600 -> "${seconds / 60} мин назад"
        seconds < 86_400 -> "${seconds / 3600} ч назад"
        else -> "${seconds / 86_400} дн назад"
    }
}

/**
 * A long key cut to its ends for display, `AbCdEfGh…WxYz0123=`: an ML-KEM-768
 * public key is 1580 characters. Keys of up to [SHORT_KEY_MAX] stay whole.
 */
fun shortKey(key: String): String =
    if (key.length <= SHORT_KEY_MAX) key else "${key.take(16)}…${key.takeLast(8)}"

private const val SHORT_KEY_MAX = 48
