package com.dedective.app.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.dedective.app.R

object RfColors {
    val CanvasBg = Color(0xFF0A0C12)
    val PanelBg = Color(0xFF121620)
    val CardBg = Color(0xFF181E2B)
    val CardElevated = Color(0xFF1F2738)
    val GridLine = Color(0xFF232D3C)
    val Border = Color(0xFF364156)

    val Cyan = Color(0xFF6EDCFF)
    val PrimaryContainer = Color(0xFF1B3A5C)
    val SlateBlue = Color(0xFF3B77C4)
    val Amber = Color(0xFFFFD650)
    val VoiceRed = Color(0xFFFF6060)
    val SignalGreen = Color(0xFF52E58C)
    val WarnOrange = Color(0xFFFFA64D)
    val MutedText = Color(0xFF9BA6B8)
    val SubtleText = Color(0xFF6F7B91)
    val PrimaryText = Color(0xFFEAF0FA)

    // Slot grid states matching gui_main.cpp slot_state_color()
    val SlotEmpty = Color(0xFF12161E)
    val SlotActive = Color(0xFF5A6E87)
    val SlotRfp = Color(0xFF5AAAFF)
    val SlotPp = Color(0xFFFFB95A)
    val SlotVoiceRfp = Color(0xFF50FFB4)
    val SlotVoicePp = Color(0xFFFF6E6E)

    // Heatmap stops matching gui_main.cpp heatmap_color()
    val Heat0 = Color(0xFF050514)
    val Heat1 = Color(0xFF0D4CB3)
    val Heat2 = Color(0xFF0DBFBF)
    val Heat3 = Color(0xFFF2D933)
    val Heat4 = Color(0xFFF2401A)
}

val SpaceGroteskFontFamily = FontFamily(
    Font(R.font.space_grotesk, FontWeight.Normal),
    Font(R.font.space_grotesk, FontWeight.Medium),
    Font(R.font.space_grotesk, FontWeight.SemiBold),
    Font(R.font.space_grotesk, FontWeight.Bold)
)

val JetBrainsMonoFontFamily = FontFamily(
    Font(R.font.jetbrains_mono, FontWeight.Normal),
    Font(R.font.jetbrains_mono, FontWeight.Medium),
    Font(R.font.jetbrains_mono, FontWeight.SemiBold)
)

private val DeDectiveDarkColorScheme = darkColorScheme(
    primary = RfColors.Cyan,
    onPrimary = Color(0xFF04131D),
    primaryContainer = Color(0xFF1B3A5C),
    onPrimaryContainer = Color(0xFFD8F3FF),
    secondary = RfColors.Amber,
    onSecondary = Color(0xFF1F1600),
    secondaryContainer = Color(0xFF3A3118),
    onSecondaryContainer = Color(0xFFFFECB3),
    tertiary = RfColors.SignalGreen,
    onTertiary = Color(0xFF042110),
    error = RfColors.VoiceRed,
    onError = Color(0xFF280505),
    background = RfColors.CanvasBg,
    onBackground = RfColors.PrimaryText,
    surface = RfColors.PanelBg,
    onSurface = RfColors.PrimaryText,
    surfaceVariant = RfColors.CardBg,
    onSurfaceVariant = RfColors.MutedText,
    outline = RfColors.Border,
    outlineVariant = RfColors.GridLine
)

val DeDectiveTypography = Typography(
    titleLarge = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.Bold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.2).sp
    ),
    titleMedium = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 20.sp
    ),
    titleSmall = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.sp,
        lineHeight = 18.sp,
        letterSpacing = 0.2.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 18.sp
    ),
    bodySmall = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 11.5.sp,
        lineHeight = 16.sp
    ),
    labelLarge = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.sp,
        lineHeight = 18.sp
    ),
    labelMedium = TextStyle(
        fontFamily = JetBrainsMonoFontFamily,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 15.sp
    ),
    labelSmall = TextStyle(
        fontFamily = JetBrainsMonoFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 10.sp,
        lineHeight = 14.sp
    )
)

private val DeDectiveShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(6.dp),
    medium = RoundedCornerShape(8.dp),
    large = RoundedCornerShape(12.dp),
    extraLarge = RoundedCornerShape(16.dp)
)

@Composable
fun DeDectiveTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DeDectiveDarkColorScheme,
        typography = DeDectiveTypography,
        shapes = DeDectiveShapes,
        content = content
    )
}
