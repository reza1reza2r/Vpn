package com.reza.vpn.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.UnfoldMore
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Outline
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.reza.vpn.data.ProtocolType
import com.reza.vpn.ui.theme.BorderCol
import com.reza.vpn.ui.theme.BorderSoft
import com.reza.vpn.ui.theme.CardAlt
import com.reza.vpn.ui.theme.CardBg
import com.reza.vpn.ui.theme.CardBgHigh
import com.reza.vpn.ui.theme.Accent
import com.reza.vpn.ui.theme.DividerCol
import com.reza.vpn.ui.theme.TextPrimary
import com.reza.vpn.ui.theme.TextSecondary
import com.reza.vpn.ui.theme.TextSoft
import com.reza.vpn.ui.theme.TrackOff

/** Translucent "glass" surface: layered dark gradient + specular 1dp border + soft inner glow. */
fun Modifier.glass(
    shape: Shape = RoundedCornerShape(30.dp),
    glow: Color = Accent,
    glowAlpha: Float = 0.14f
): Modifier = this.drawWithCache {
    val outline = shape.createOutline(size, layoutDirection, this)
    val path = when (outline) {
        is Outline.Rounded -> Path().apply { addRoundRect(outline.roundRect) }
        is Outline.Rectangle -> Path().apply { addRect(outline.rect) }
        else -> Path().apply { addRect(androidx.compose.ui.geometry.Rect(Offset.Zero, size)) }
    }
    val fill = Brush.verticalGradient(
        0f to Color(0xF2262D35),
        0.28f to Color(0xE61B2127),
        0.75f to Color(0xD9141A1F),
        1f to Color(0xE60B0F13),
        endY = size.height
    )
    val border = Brush.verticalGradient(
        0f to Color(0x99FFFFFF),
        0.25f to Color(0x2EFFFFFF),
        0.6f to Color(0x1AFFFFFF),
        1f to Color(0x55FFFFFF),
        endY = size.height
    )
    val innerGlow = Brush.radialGradient(
        colors = listOf(glow.copy(alpha = glowAlpha), Color.Transparent),
        center = Offset(size.width * 0.18f, 0f),
        radius = size.width * 0.75f
    )
    onDrawWithContent {
        clipPath(path) {
            drawRect(brush = fill)
            drawRect(brush = innerGlow)
            // subtle bottom sheen
            drawRect(
                brush = Brush.verticalGradient(
                    colors = listOf(Color.Transparent, Color(0x14FFFFFF)),
                    startY = size.height * 0.72f,
                    endY = size.height
                )
            )
        }
        drawContent()
        drawPath(path = path, brush = border, style = Stroke(width = 1.dp.toPx()))
        // second hairline highlight for crisp glass edge
        drawPath(
            path = path,
            brush = Brush.verticalGradient(
                colors = listOf(Color(0x40FFFFFF), Color.Transparent),
                endY = size.height * 0.5f
            ),
            style = Stroke(width = 0.6.dp.toPx())
        )
    }
}

@Composable
fun SectionCard(
    modifier: Modifier = Modifier,
    contentPadding: Dp = 18.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(CardBg)
            .border(1.dp, BorderCol, RoundedCornerShape(20.dp))
            .padding(contentPadding),
        content = content
    )
}

@Composable
fun HairlineDivider(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(DividerCol)
    )
}

@Composable
fun RezaSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    enabled: Boolean = true
) {
    Switch(
        checked = checked,
        onCheckedChange = onCheckedChange,
        enabled = enabled,
        colors = SwitchDefaults.colors(
            // v1.0.7 monochrome: white track with a dark knob when on; white knob + dark track when off.
            checkedThumbColor = Color(0xFF0B0D10),
            checkedTrackColor = Color.White,
            checkedBorderColor = Color.White,
            uncheckedThumbColor = Color.White,
            uncheckedTrackColor = TrackOff,
            uncheckedBorderColor = Color.Transparent
        )
    )
}

@Composable
fun SwitchSettingRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    subtitle: String? = null,
    titleColor: Color = TextPrimary,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = title,
                color = titleColor,
                fontSize = 16.sp,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f)
            )
            RezaSwitch(checked = checked, onCheckedChange = onCheckedChange)
        }
        if (!subtitle.isNullOrBlank()) {
            Spacer(Modifier.height(4.dp))
            Text(text = subtitle, color = TextSoft, fontSize = 12.5.sp, lineHeight = 17.sp)
            Spacer(Modifier.height(6.dp))
        }
    }
}

@Composable
fun ArrowSettingRow(
    icon: (@Composable () -> Unit)? = null,
    title: String,
    titleColor: Color = TextPrimary,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 16.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (icon != null) {
            icon()
            Spacer(Modifier.width(14.dp))
        }
        Text(
            text = title,
            color = titleColor,
            fontSize = 16.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.weight(1f)
        )
        Icon(
            imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
            contentDescription = null,
            tint = TextSecondary,
            modifier = Modifier.size(24.dp)
        )
    }
}

@Composable
fun BackHeader(title: String, onBack: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 10.dp, bottom = 14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(50))
                .clickable(onClick = onBack),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                contentDescription = "Back",
                tint = Color.White,
                modifier = Modifier.size(26.dp)
            )
        }
        Spacer(Modifier.width(6.dp))
        Text(
            text = title,
            color = TextPrimary,
            fontSize = 23.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun SelectorText(
    value: String,
    options: List<String>,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    var expanded by remember { mutableStateOf(false) }
    Box(modifier = modifier) {
        Row(
            modifier = Modifier
                .clip(RoundedCornerShape(8.dp))
                .clickable { expanded = true }
                .padding(horizontal = 4.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(text = value, color = Accent, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Spacer(Modifier.width(4.dp))
            Icon(
                imageVector = Icons.Filled.UnfoldMore,
                contentDescription = null,
                tint = Accent,
                modifier = Modifier.size(20.dp)
            )
        }
        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
            containerColor = CardAlt,
            modifier = Modifier.background(CardAlt)
        ) {
            options.forEach { option ->
                DropdownMenuItem(
                    text = {
                        Text(
                            text = option,
                            color = if (option == value) Accent else TextPrimary,
                            fontSize = 15.sp
                        )
                    },
                    onClick = {
                        expanded = false
                        onSelect(option)
                    }
                )
            }
        }
    }
}

@Composable
fun FieldBox(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    placeholder: String = "",
    keyboardType: KeyboardType = KeyboardType.Text,
    singleLine: Boolean = true,
    textSize: Int = 15
) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(CardBg)
            .border(1.dp, BorderSoft, RoundedCornerShape(10.dp))
            .padding(horizontal = 14.dp, vertical = 13.dp)
    ) {
        if (value.isEmpty() && placeholder.isNotEmpty()) {
            Text(text = placeholder, color = TextSecondary.copy(alpha = 0.6f), fontSize = textSize.sp)
        }
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = singleLine,
            textStyle = TextStyle(
                color = Accent,
                fontSize = textSize.sp,
                fontFamily = FontFamily.Monospace
            ),
            cursorBrush = SolidColor(Accent),
            keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
            modifier = Modifier.fillMaxWidth()
        )
    }
}

@Composable
fun PlainFieldBox(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    placeholder: String = "",
    keyboardType: KeyboardType = KeyboardType.Text,
    singleLine: Boolean = true
) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(CardBgHigh)
            .border(1.dp, BorderSoft, RoundedCornerShape(12.dp))
            .padding(horizontal = 14.dp, vertical = 13.dp)
    ) {
        if (value.isEmpty() && placeholder.isNotEmpty()) {
            Text(text = placeholder, color = TextSecondary.copy(alpha = 0.6f), fontSize = 14.sp)
        }
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = singleLine,
            textStyle = TextStyle(color = TextPrimary, fontSize = 14.sp),
            cursorBrush = SolidColor(Accent),
            keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
            modifier = Modifier.fillMaxWidth()
        )
    }
}

@Composable
fun SmallPillButton(
    text: String,
    icon: (@Composable () -> Unit)? = null,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(Color(0x14FFFFFF))
            .border(1.dp, Color(0xFF3A4149), RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (icon != null) {
            icon()
            Spacer(Modifier.width(8.dp))
        }
        Text(text = text, color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
fun LabelText(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        color = TextSecondary,
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium,
        letterSpacing = 1.sp,
        modifier = modifier
    )
}

// ───────────── protocol styling ─────────────

data class ProtocolStyle(val strip: Color, val textColor: Color, val label: String, val dot: Color)

// v1.0.7: every protocol strip is neutral obsidian/white glass (no cyan, teal, amber, purple or pink).
fun protocolStyle(protocol: ProtocolType): ProtocolStyle = when (protocol) {
    ProtocolType.VLESS -> ProtocolStyle(Color(0xFF2E353D), Color(0xFFF2F4F6), "VLESS", Color(0xFFE5E7EB))
    ProtocolType.VMESS -> ProtocolStyle(Color(0xFF2A3037), Color(0xFFC6CDD3), "VMESS", Color(0xFF9AA3AB))
    ProtocolType.TROJAN -> ProtocolStyle(Color(0xFF353C44), Color(0xFFE5E7EB), "TROJAN", Color(0xFFC6CDD3))
    ProtocolType.SHADOWSOCKS -> ProtocolStyle(Color(0xFF2A3037), Color(0xFFC6CDD3), "SS", Color(0xFF9AA3AB))
    ProtocolType.WIREGUARD -> ProtocolStyle(Color(0xFF333A42), Color(0xFFF2F4F6), "WG", Color(0xFFE5E7EB))
    ProtocolType.SOCKS -> ProtocolStyle(Color(0xFF2A3037), Color(0xFFC6CDD3), "SOCKS", Color(0xFF9AA3AB))
    ProtocolType.HTTP -> ProtocolStyle(Color(0xFF2A3037), Color(0xFFC6CDD3), "HTTP", Color(0xFF9AA3AB))
    ProtocolType.JSON -> ProtocolStyle(Color(0xFF2A3037), Color(0xFFC6CDD3), "JSON", Color(0xFF9AA3AB))
}

@Composable
fun ProtocolStrip(protocol: ProtocolType, modifier: Modifier = Modifier) {
    val style = protocolStyle(protocol)
    Box(
        modifier = modifier
            .width(34.dp)
            .background(style.strip),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = style.label,
            color = style.textColor,
            fontSize = if (style.label.length > 5) 9.sp else 11.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.8.sp,
            maxLines = 1,
            modifier = Modifier.rotate(-90f)
        )
    }
}

@Composable
fun PingBadge(pingMs: Long, modifier: Modifier = Modifier) {
    val text = if (pingMs > 0) "$pingMs ms" else "Timeout"
    // v1.0.7: monochrome badges — green is reserved for the "Connected" status dot only.
    val bg = if (pingMs > 0) Color(0xFFE5E7EB) else Color(0xFF394047)
    val fg = if (pingMs > 0) Color(0xFF0B0D10) else TextSoft
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(6.dp))
            .background(bg)
            .padding(horizontal = 8.dp, vertical = 3.dp)
    ) {
        Text(text = text, color = fg, fontSize = 11.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
fun RowScope.WeightSpacer(weight: Float = 1f) {
    Spacer(Modifier.weight(weight))
}
