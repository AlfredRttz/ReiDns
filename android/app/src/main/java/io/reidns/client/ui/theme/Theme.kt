package io.reidns.client.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object SignalColors {
    val Void = Color(0xFF120B07)
    val Card = Color(0xFF1C120C)
    val Elevated = Color(0xFF281B13)
    val Border = Color(0xFF3C281C)
    val BorderBright = Color(0xFF5A3D2B)

    val Coffee = Color(0xFFAD7446)
    val CoffeeDeep = Color(0xFF6E4020)
    val CoffeeDim = Color(0xFF3A2314)
    val Amber = Color(0xFFD69A52)
    val AmberDim = Color(0xFF38230E)
    val Coral = Color(0xFFD95B5B)
    val CoralDim = Color(0xFF381715)
    val Ice = Color(0xFFC2A382)

    val TextPrimary = Color(0xFFF5EDE5)
    val TextSecondary = Color(0xFFBFA894)
    val TextMuted = Color(0xFF836C5A)
}

private val EspressoScheme = darkColorScheme(
    primary = SignalColors.Coffee,
    onPrimary = SignalColors.Void,
    primaryContainer = SignalColors.CoffeeDim,
    onPrimaryContainer = SignalColors.Coffee,
    secondary = SignalColors.Amber,
    onSecondary = Color(0xFF261606),
    secondaryContainer = SignalColors.AmberDim,
    onSecondaryContainer = SignalColors.Amber,
    tertiary = SignalColors.Ice,
    background = SignalColors.Void,
    onBackground = SignalColors.TextPrimary,
    surface = SignalColors.Card,
    onSurface = SignalColors.TextPrimary,
    surfaceVariant = SignalColors.Elevated,
    onSurfaceVariant = SignalColors.TextSecondary,
    outline = SignalColors.Border,
    outlineVariant = SignalColors.BorderBright,
    error = SignalColors.Coral,
    errorContainer = SignalColors.CoralDim,
    onError = Color(0xFF2D0A09)
)

private val ReiTypography = Typography(
    headlineSmall = TextStyle(
        fontSize = 22.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = (-0.3).sp,
        color = SignalColors.TextPrimary
    ),
    titleMedium = TextStyle(
        fontSize = 16.sp,
        fontWeight = FontWeight.SemiBold,
        color = SignalColors.TextPrimary
    ),
    bodyMedium = TextStyle(
        fontSize = 14.sp,
        color = SignalColors.TextPrimary
    ),
    bodySmall = TextStyle(
        fontSize = 12.sp,
        color = SignalColors.TextSecondary
    ),
    labelMedium = TextStyle(
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium,
        fontFamily = FontFamily.Monospace,
        letterSpacing = 0.4.sp
    ),
    labelSmall = TextStyle(
        fontSize = 10.sp,
        fontWeight = FontWeight.Medium,
        fontFamily = FontFamily.Monospace,
        letterSpacing = 0.6.sp
    )
)

@Composable
fun ReiDnsTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = EspressoScheme,
        typography = ReiTypography,
        content = content
    )
}
