package com.qrshield.app.presentation.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

object ShieldPalette {
    val CreamCanvas = Color(0xFFFDF9EE)
    val InkBlack = Color(0xFF141413)
    val CoralPink = Color(0xFFFF4081)
    val PastelLilac = Color(0xFFEAD9FA)
    val PastelYellow = Color(0xFFFDF09E)
    val PastelMint = Color(0xFFD9F7E8)
    val PastelPink = Color(0xFFFCE1EE)
    val PastelBlue = Color(0xFFDCEBFE)
    val WarmCreamCard = Color(0xFFFFF9D6)

    val DarkCanvas = Color(0xFF141318)
    val DarkSurface = Color(0xFF1E1C24)
    val DarkText = Color(0xFFF4EFE6)

    val SafeGreen = Color(0xFF15803D)
    val CautionAmber = Color(0xFFB45309)
    val DangerRed = Color(0xFFBE123C)
}

private val LightColors = lightColorScheme(
    primary = ShieldPalette.CoralPink,
    onPrimary = Color.White,
    secondary = ShieldPalette.PastelLilac,
    onSecondary = ShieldPalette.InkBlack,
    background = ShieldPalette.CreamCanvas,
    onBackground = ShieldPalette.InkBlack,
    surface = ShieldPalette.WarmCreamCard,
    onSurface = ShieldPalette.InkBlack,
    surfaceVariant = ShieldPalette.PastelBlue,
    onSurfaceVariant = ShieldPalette.InkBlack,
    error = ShieldPalette.DangerRed,
    onError = Color.White,
    outline = ShieldPalette.InkBlack
)

private val DarkColors = darkColorScheme(
    primary = ShieldPalette.CoralPink,
    onPrimary = Color.White,
    secondary = Color(0xFF392B4D),
    onSecondary = ShieldPalette.DarkText,
    background = ShieldPalette.DarkCanvas,
    onBackground = ShieldPalette.DarkText,
    surface = ShieldPalette.DarkSurface,
    onSurface = ShieldPalette.DarkText,
    surfaceVariant = Color(0xFF282532),
    onSurfaceVariant = ShieldPalette.DarkText,
    error = Color(0xFFFB7185),
    onError = Color(0xFF4C0519),
    outline = Color(0xFF6B6578)
)

private val ShieldTypography = Typography(
    displaySmall = TextStyle(
        fontFamily = FontFamily.Serif,
        fontWeight = FontWeight.Bold,
        fontSize = 32.sp,
        lineHeight = 38.sp
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.Serif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 22.sp,
        lineHeight = 28.sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 14.sp
    )
)

object ShieldShapes {
    val Card = RoundedCornerShape(16.dp)
    val Pill = RoundedCornerShape(50)
    fun cardBorder(darkTheme: Boolean): BorderStroke = BorderStroke(
        width = 1.5.dp,
        color = if (darkTheme) Color(0x47F4EFE6) else ShieldPalette.InkBlack
    )
}

@Composable
fun QrShieldTheme(
    darkTheme: Boolean = true,
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        typography = ShieldTypography,
        content = content
    )
}
