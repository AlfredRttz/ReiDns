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
    val Void = Color(0xFF0A0E14)
    val Card = Color(0xFF121821)
    val Elevated = Color(0xFF18212E)
    val Border = Color(0xFF1E2937)
    val BorderBright = Color(0xFF2B3B4E)

    val Mint = Color(0xFF10E5A5)
    val MintDim = Color(0xFF0A332A)
    val Amber = Color(0xFFF5A623)
    val AmberDim = Color(0xFF3A2A0E)
    val Coral = Color(0xFFFF5A6E)
    val CoralDim = Color(0xFF3B151D)
    val Ice = Color(0xFF5FB8FF)

    val TextPrimary = Color(0xFFEEF3F8)
    val TextSecondary = Color(0xFF8FA0B5)
    val TextMuted = Color(0xFF5E7188)
}

private val ObsidianScheme = darkColorScheme(
    primary = SignalColors.Mint,
    onPrimary = Color(0xFF032319),
    primaryContainer = SignalColors.MintDim,
    onPrimaryContainer = SignalColors.Mint,
    secondary = SignalColors.Amber,
    onSecondary = Color(0xFF291A00),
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
    onError = Color(0xFF2D0409)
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
        colorScheme = ObsidianScheme,
        typography = ReiTypography,
        content = content
    )
}
