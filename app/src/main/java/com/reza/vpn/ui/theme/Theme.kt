package com.reza.vpn.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

// v1.0.7: pure obsidian-black + frosted white glass — every cyan / teal / turquoise tint
// was removed (Reza: «یکم فیروزه رنگی هم شده نمی‌خوام داشته باشه»). The only colours left
// in the app are white/grey neutrals, red for error text and a subtle green for the
// active "Connected" dot.
val Bg = Color(0xFF000000)
val BgSoft = Color(0xFF07080A)
val CardBg = Color(0xFF15191D)
val CardBgHigh = Color(0xFF1C2127)
val CardAlt = Color(0xFF1B1F24)
val BorderCol = Color(0xFF262C32)
val BorderSoft = Color(0xFF343B43)
val Accent = Color(0xFFFFFFFF)
val AccentBright = Color(0xFFFFFFFF)
val AccentSoft = Color(0xFFE5E7EB)
val AccentMuted = Color(0xFF9CA3AF)
val AccentTint = Color(0xFF262B31)
val AccentTintSoft = Color(0xFF1B2025)
val AccentDeep = Color(0xFF6B7280)
val AccentGradientStart = Color(0xFF2A3037)
val AccentGradientEnd = Color(0xFF151A1F)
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
    primary = Accent,
    onPrimary = Color(0xFF0B0D10),
    primaryContainer = AccentTint,
    onPrimaryContainer = AccentSoft,
    secondary = AccentSoft,
    onSecondary = Color(0xFF0B0D10),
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
