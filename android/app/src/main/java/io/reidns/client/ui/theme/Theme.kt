package io.reidns.client.ui.theme

import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.sp
import io.reidns.client.R
import io.reidns.client.model.AppLanguage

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

val VazirmatnFamily = FontFamily(
    Font(R.font.vazirmatn_regular, FontWeight.Normal),
    Font(R.font.vazirmatn_medium, FontWeight.Medium),
    Font(R.font.vazirmatn_semibold, FontWeight.SemiBold),
    Font(R.font.vazirmatn_bold, FontWeight.Bold)
)

val LocalUiFont = compositionLocalOf<FontFamily> { FontFamily.Default }
val LocalUiMonoFont = compositionLocalOf<FontFamily> { FontFamily.Monospace }
val LocalIsRtl = compositionLocalOf { false }

fun Modifier.mirrorInRtl(isRtl: Boolean): Modifier =
    if (isRtl) this.scale(scaleX = -1f, scaleY = 1f) else this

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

private fun buildTypography(isFa: Boolean): Typography {
    val bodyFont = if (isFa) VazirmatnFamily else FontFamily.Default
    val labelFont = if (isFa) VazirmatnFamily else FontFamily.Monospace
    val dir = if (isFa) TextDirection.Rtl else TextDirection.Ltr
    val lsHeadline = if (isFa) 0.sp else (-0.3).sp
    val lsLabelMed = if (isFa) 0.sp else 0.4.sp
    val lsLabelSmall = if (isFa) 0.sp else 0.6.sp

    return Typography(
        displayLarge = TextStyle(fontFamily = bodyFont, textDirection = dir, color = SignalColors.TextPrimary),
        displayMedium = TextStyle(fontFamily = bodyFont, textDirection = dir, color = SignalColors.TextPrimary),
        displaySmall = TextStyle(fontFamily = bodyFont, textDirection = dir, color = SignalColors.TextPrimary),
        headlineLarge = TextStyle(fontFamily = bodyFont, textDirection = dir, color = SignalColors.TextPrimary),
        headlineMedium = TextStyle(fontFamily = bodyFont, textDirection = dir, color = SignalColors.TextPrimary),
        headlineSmall = TextStyle(
            fontFamily = bodyFont,
            textDirection = dir,
            fontSize = 22.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = lsHeadline,
            color = SignalColors.TextPrimary
        ),
        titleLarge = TextStyle(fontFamily = bodyFont, textDirection = dir, fontWeight = FontWeight.SemiBold, color = SignalColors.TextPrimary),
        titleMedium = TextStyle(
            fontFamily = bodyFont,
            textDirection = dir,
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold,
            color = SignalColors.TextPrimary
        ),
        titleSmall = TextStyle(fontFamily = bodyFont, textDirection = dir, fontWeight = FontWeight.Medium, color = SignalColors.TextPrimary),
        bodyLarge = TextStyle(fontFamily = bodyFont, textDirection = dir, fontSize = 15.sp, color = SignalColors.TextPrimary),
        bodyMedium = TextStyle(fontFamily = bodyFont, textDirection = dir, fontSize = 14.sp, color = SignalColors.TextPrimary),
        bodySmall = TextStyle(fontFamily = bodyFont, textDirection = dir, fontSize = 12.sp, color = SignalColors.TextSecondary),
        labelLarge = TextStyle(fontFamily = labelFont, textDirection = dir, fontSize = 13.sp, fontWeight = FontWeight.Medium, letterSpacing = lsLabelMed),
        labelMedium = TextStyle(
            fontFamily = labelFont,
            textDirection = dir,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            letterSpacing = lsLabelMed
        ),
        labelSmall = TextStyle(
            fontFamily = labelFont,
            textDirection = dir,
            fontSize = 10.sp,
            fontWeight = FontWeight.Medium,
            letterSpacing = lsLabelSmall
        )
    )
}

@Composable
fun ReiDnsTheme(
    language: AppLanguage = AppLanguage.EN,
    content: @Composable () -> Unit
) {
    val isFa = language == AppLanguage.FA
    val uiFont = if (isFa) VazirmatnFamily else FontFamily.Default
    val uiMono = if (isFa) VazirmatnFamily else FontFamily.Monospace
    val dir = if (isFa) LayoutDirection.Rtl else LayoutDirection.Ltr
    val textDir = if (isFa) TextDirection.Rtl else TextDirection.Ltr

    CompositionLocalProvider(
        LocalLayoutDirection provides dir,
        LocalUiFont provides uiFont,
        LocalUiMonoFont provides uiMono,
        LocalIsRtl provides isFa
    ) {
        MaterialTheme(
            colorScheme = EspressoScheme,
            typography = buildTypography(isFa)
        ) {
            CompositionLocalProvider(
                LocalTextStyle provides LocalTextStyle.current.copy(
                    fontFamily = uiFont,
                    textDirection = textDir,
                    letterSpacing = if (isFa) 0.sp else LocalTextStyle.current.letterSpacing
                ),
                content = content
            )
        }
    }
}
