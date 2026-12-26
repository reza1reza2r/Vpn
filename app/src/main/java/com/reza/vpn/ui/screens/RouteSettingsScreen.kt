package com.reza.vpn.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.reza.vpn.data.AppSettings
import com.reza.vpn.data.ConfigBuilder
import com.reza.vpn.ui.components.BackHeader
import com.reza.vpn.ui.components.HairlineDivider
import com.reza.vpn.ui.components.PlainFieldBox
import com.reza.vpn.ui.components.SectionCard
import com.reza.vpn.ui.theme.BorderSoft
import com.reza.vpn.ui.theme.Accent
import com.reza.vpn.ui.theme.RedAccent
import com.reza.vpn.ui.theme.TextPrimary
import com.reza.vpn.ui.theme.TextSecondary
import com.reza.vpn.ui.theme.TextSoft

private data class RouteMode(val id: String, val title: String, val subtitle: String)

private val ROUTE_MODES = listOf(
    RouteMode("bypass_iran", "Bypass Iran/LAN", "Iranian and private IPs connect directly (geoip:ir, geoip:private); everything else uses the proxy."),
    RouteMode("global", "Global", "All traffic goes through the proxy."),
    RouteMode("bypass_lan", "Bypass LAN", "Private/LAN IPs connect directly (geoip:private); everything else uses the proxy.")
)

@Composable
fun RouteSettingsScreen(
    settings: AppSettings,
    onBack: () -> Unit,
    onSettingsChange: ((AppSettings) -> AppSettings) -> Unit
) {
    var newRule by remember { mutableStateOf("") }
    var ruleError by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
            .padding(bottom = 40.dp)
    ) {
        BackHeader("Route Settings", onBack)

        SectionCard(contentPadding = 16.dp) {
            Text("Mode", color = TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(10.dp))
            ROUTE_MODES.forEachIndexed { index, mode ->
                val selected = settings.routeMode == mode.id
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(if (selected) Color(0xFF23282E) else Color.Transparent)
                        .border(1.dp, if (selected) Accent.copy(alpha = 0.6f) else Color.Transparent, RoundedCornerShape(12.dp))
                        .clickable { onSettingsChange { it.copy(routeMode = mode.id) } }
                        .padding(12.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    Box(
                        modifier = Modifier
                            .padding(top = 3.dp)
                            .size(18.dp)
                            .clip(CircleShape)
                            .border(2.dp, if (selected) Accent else TextSecondary, CircleShape),
                        contentAlignment = Alignment.Center
                    ) {
                        if (selected) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(Accent)
                            )
                        }
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = mode.title,
                            color = if (selected) Accent else TextPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(Modifier.height(3.dp))
                        Text(text = mode.subtitle, color = TextSoft, fontSize = 12.5.sp, lineHeight = 17.sp)
                    }
                }
                if (index != ROUTE_MODES.lastIndex) Spacer(Modifier.height(6.dp))
            }
        }

        Spacer(Modifier.height(14.dp))

        SectionCard(contentPadding = 16.dp) {
            Text("Custom rules", color = TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Examples:  domain:example.com -> direct  ·  ip:1.2.3.4/32 -> proxy  ·  keyword:ads -> block  ·  or a full Xray rule JSON",
                color = TextSoft,
                fontSize = 12.5.sp,
                lineHeight = 17.sp
            )
            Spacer(Modifier.height(12.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                PlainFieldBox(
                    value = newRule,
                    onValueChange = { newRule = it; ruleError = "" },
                    placeholder = "domain:example.com -> direct",
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(6.dp))
                IconButton(onClick = {
                    val line = newRule.trim()
                    if (line.isEmpty()) return@IconButton
                    if (ConfigBuilder.parseCustomRule(line) == null) {
                        ruleError = "Invalid rule format"
                    } else {
                        onSettingsChange { it.copy(customRules = it.customRules + line) }
                        newRule = ""
                    }
                }) {
                    Icon(Icons.Outlined.Add, contentDescription = "Add rule", tint = Accent, modifier = Modifier.size(26.dp))
                }
            }
            if (ruleError.isNotBlank()) {
                Spacer(Modifier.height(6.dp))
                Text(ruleError, color = RedAccent, fontSize = 12.5.sp)
            }
            if (settings.customRules.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                HairlineDivider()
                settings.customRules.forEach { rule ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = rule,
                            color = TextPrimary,
                            fontSize = 13.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.weight(1f)
                        )
                        IconButton(onClick = {
                            onSettingsChange { s -> s.copy(customRules = s.customRules - rule) }
                        }) {
                            Icon(
                                imageVector = Icons.Outlined.DeleteOutline,
                                contentDescription = "Delete rule",
                                tint = RedAccent,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}
