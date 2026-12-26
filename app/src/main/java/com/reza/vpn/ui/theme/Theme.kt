package com.reza.vpn.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

// Palette extracted from the V2Box screenshots
val Bg = Color(0xFF000000)
val BgSoft = Color(0xFF06090B)
val CardBg = Color(0xFF15191D)
val CardBgHigh = Color(0xFF1C2127)
val CardAlt = Color(0xFF1B1F24)
val BorderCol = Color(0xFF262C32)
val BorderSoft = Color(0xFF343B43)
val Cyan = Color(0xFF5CE1E6)
val CyanBright = Color(0xFF8AF0F4)
val CyanDeep = Color(0xFF2EB8CE)
val CyanTint = Color(0xFF1A3A40)
val CyanTintSoft = Color(0xFF14303A)
val Teal = Color(0xFF2DD4BF)
val TextPrimary = Color(0xFFFFFFFF)
val TextSecondary = Color(0xFF9AA3AB)
val TextMuted = Color(0xFF7B858E)
val TextSoft = Color(0xFFC6CDD3)
val GreenPill = Color(0xFF2BD67B)
val GreenPillText = Color(0xFF04240F)
val RedAccent = Color(0xFFF0605D)
val TrackOff = Color(0xFF2A3036)
val DividerCol = Color(0xFF242A30)

val RezaColors = darkColorScheme(
    primary = Cyan,
    onPrimary = Color(0xFF002022),
    primaryContainer = CyanTint,
    onPrimaryContainer = CyanBright,
    secondary = Teal,
    onSecondary = Color(0xFF00201C),
    background = Bg,
    onBackground = TextPrimary,
    surface = CardBg,
    onSurface = TextPrimary,
    surfaceVariant = CardBgHigh,
    onSurfaceVariant = TextSecondary,
    outline = BorderSoft,
    outlineVariant = BorderCol,
    error = RedAccent,
    onError = Color(0xFF2B0604)
)

val RezaTypography = Typography(
    titleLarge = TextStyle(fontSize = 22.sp, fontWeight = FontWeight.Bold, color = TextPrimary),
    titleMedium = TextStyle(fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary),
    bodyLarge = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.Normal, color = TextPrimary),
    bodyMedium = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.Normal, color = TextSoft),
    bodySmall = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.Normal, color = TextSecondary),
    labelMedium = TextStyle(fontSize = 13.sp, fontWeight = FontWeight.Medium, color = TextSecondary)
)

@Composable
fun RezaTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = RezaColors,
        typography = RezaTypography,
        content = content
    )
}
