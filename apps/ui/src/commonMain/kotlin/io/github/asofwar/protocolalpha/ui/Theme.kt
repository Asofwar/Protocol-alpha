package io.github.asofwar.protocolalpha.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val LightColors = lightColorScheme(
    primary = Color(0xFF0064D7),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE0EDFF),
    onPrimaryContainer = Color(0xFF004FAF),
    secondary = Color(0xFF535966),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE8E8EE),
    onSecondaryContainer = Color(0xFF161619),
    tertiary = Color(0xFF14743A),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFDDF6E7),
    onTertiaryContainer = Color(0xFF0D612F),
    background = Color(0xFFF2F2F7),
    onBackground = Color(0xFF111114),
    surface = Color.White,
    onSurface = Color(0xFF111114),
    surfaceVariant = Color(0xFFE5E5EB),
    onSurfaceVariant = Color(0xFF606069),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFF7F7FB),
    surfaceContainer = Color(0xFFEEEEF3),
    surfaceContainerHigh = Color(0xFFE6E6ED),
    surfaceContainerHighest = Color(0xFFDFDFE6),
    outline = Color(0xFF85858F),
    outlineVariant = Color(0xFFD6D6DD),
    inverseSurface = Color(0xFF242428),
    inverseOnSurface = Color.White,
    error = Color(0xFFC82A20),
    errorContainer = Color(0xFFFFE8E5),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF62ADFF),
    onPrimary = Color(0xFF002955),
    primaryContainer = Color(0xFF15345A),
    onPrimaryContainer = Color(0xFFB3D9FF),
    secondary = Color(0xFFBCBFCA),
    onSecondary = Color(0xFF282A30),
    secondaryContainer = Color(0xFF36363B),
    onSecondaryContainer = Color(0xFFF2F2F7),
    tertiary = Color(0xFF55DC86),
    onTertiary = Color(0xFF052710),
    tertiaryContainer = Color(0xFF133C26),
    onTertiaryContainer = Color(0xFF9BF5B3),
    background = Color.Black,
    onBackground = Color(0xFFF8F8FB),
    surface = Color(0xFF1C1C1E),
    onSurface = Color(0xFFF8F8FB),
    surfaceVariant = Color(0xFF3A3A3C),
    onSurfaceVariant = Color(0xFFB0B0B9),
    surfaceContainerLowest = Color(0xFF101012),
    surfaceContainerLow = Color(0xFF171719),
    surfaceContainer = Color(0xFF2C2C2E),
    surfaceContainerHigh = Color(0xFF343437),
    surfaceContainerHighest = Color(0xFF414145),
    outline = Color(0xFF93939E),
    outlineVariant = Color(0xFF3F3F43),
    inverseSurface = Color(0xFFEAEAF0),
    inverseOnSurface = Color(0xFF171719),
    error = Color(0xFFFF8076),
    errorContainer = Color(0xFF4D2221),
)

private fun type(size: Int, line: Int, weight: FontWeight, tracking: Double = 0.0) = TextStyle(
    fontSize = size.sp,
    lineHeight = line.sp,
    fontWeight = weight,
    letterSpacing = tracking.sp,
)

private val AppType = Typography(
    headlineLarge = type(34, 41, FontWeight.Bold, -0.9),
    headlineMedium = type(28, 35, FontWeight.Bold, -0.65),
    headlineSmall = type(23, 29, FontWeight.Bold, -0.4),
    titleLarge = type(21, 27, FontWeight.SemiBold, -0.3),
    titleMedium = type(17, 22, FontWeight.SemiBold, -0.2),
    titleSmall = type(15, 20, FontWeight.SemiBold, -0.1),
    bodyLarge = type(17, 22, FontWeight.Normal, -0.2),
    bodyMedium = type(15, 20, FontWeight.Normal, -0.1),
    bodySmall = type(13, 18, FontWeight.Normal),
    labelLarge = type(16, 21, FontWeight.Medium, -0.15),
    labelMedium = type(13, 17, FontWeight.Medium),
    labelSmall = type(11, 14, FontWeight.SemiBold),
)

private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(24.dp),
)

/** Indicators always accompany a status label or switch. */
object StatusColors {
    /** Tunnel is up. */
    val up = Color(0xFF31BC5B)

    /** Tunnel is starting. */
    val connecting = Color(0xFFFF9500)

    /** Tunnel failed. */
    val error = Color(0xFFFF453A)

    /** Tunnel is down. */
    val down = Color(0xFF8E8E93)
}

/** The colour scheme for [mode]. */
@Composable
fun colorSchemeFor(mode: ThemeMode): ColorScheme {
    val dark = when (mode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
    }
    return if (dark) DarkColors else LightColors
}

/** Material theme of the apps. */
@Composable
fun AlphaTheme(mode: ThemeMode, content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = colorSchemeFor(mode), typography = AppType, shapes = AppShapes, content = content)
}
