package com.reza.vpn.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Error
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.reza.vpn.data.AppSettings
import com.reza.vpn.ui.components.BackHeader
import com.reza.vpn.ui.components.FieldBox
import com.reza.vpn.ui.components.HairlineDivider
import com.reza.vpn.ui.components.SectionCard
import com.reza.vpn.ui.components.SwitchSettingRow
import com.reza.vpn.ui.theme.Accent
import com.reza.vpn.ui.theme.TextPrimary
import com.reza.vpn.ui.theme.TextSecondary

@Composable
fun TunnelSettingsScreen(
    settings: AppSettings,
    onBack: () -> Unit,
    onOpenLogs: () -> Unit,
    onOpenPerApp: () -> Unit,
    onSettingsChange: ((AppSettings) -> AppSettings) -> Unit
) {
    var socksText by remember { mutableStateOf(settings.socksPort.toString()) }
    var httpText by remember { mutableStateOf(settings.httpPort.toString()) }
    LaunchedEffect(settings.socksPort) { socksText = settings.socksPort.toString() }
    LaunchedEffect(settings.httpPort) { httpText = settings.httpPort.toString() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
            .padding(bottom = 40.dp)
    ) {
        BackHeader("Tunnel Settings", onBack)
        SectionCard(contentPadding = 18.dp) {
            // Show Logs
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onOpenLogs)
                    .padding(vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = Icons.Outlined.Error,
                    contentDescription = null,
                    tint = Accent,
                    modifier = Modifier.size(22.dp)
                )
                Spacer(Modifier.size(12.dp))
                Text(
                    text = "Show Logs",
                    color = Accent,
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
            HairlineDivider(Modifier.padding(vertical = 10.dp))

            SwitchSettingRow(
                title = "AllowInsecure",
                checked = settings.allowInsecure,
                onCheckedChange = { v -> onSettingsChange { it.copy(allowInsecure = v) } },
                subtitle = "When TLS, the default allowInsecure"
            )
            HairlineDivider(Modifier.padding(vertical = 10.dp))

            SwitchSettingRow(
                title = "Enable local proxy",
                checked = settings.enableLocalProxy,
                onCheckedChange = { v -> onSettingsChange { it.copy(enableLocalProxy = v) } },
                subtitle = "When disabled, no SOCKS proxy is available, so subscription updates and similar actions cannot use the proxy"
            )
            HairlineDivider(Modifier.padding(vertical = 10.dp))

            SwitchSettingRow(
                title = "Enable IPv6",
                checked = settings.enableIpv6,
                onCheckedChange = { v -> onSettingsChange { it.copy(enableIpv6 = v) } },
                subtitle = "Add IPv6 address and routes to the VPN interface"
            )
            HairlineDivider(Modifier.padding(vertical = 10.dp))

            SwitchSettingRow(
                title = "Prefer IPv6",
                checked = settings.preferIpv6,
                onCheckedChange = { v -> onSettingsChange { it.copy(preferIpv6 = v) } },
                subtitle = "Prefer IPv6 addresses when resolving domain names"
            )
            HairlineDivider(Modifier.padding(vertical = 10.dp))

            SwitchSettingRow(
                title = "Allow connections from the LAN",
                checked = settings.allowLan,
                onCheckedChange = { v -> onSettingsChange { it.copy(allowLan = v) } },
                subtitle = "Other devices can connect to proxy by your ip address through local proxy, Only enable in trusted network to avoid unauthorized connection"
            )
            Spacer(Modifier.height(8.dp))

            Text("Socks5 Port", color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(8.dp))
            FieldBox(
                value = socksText,
                onValueChange = { v ->
                    val digits = v.filter { it.isDigit() }.take(5)
                    socksText = digits
                    digits.toIntOrNull()?.let { port ->
                        if (port in 1..65535) onSettingsChange { it.copy(socksPort = port) }
                    }
                }
            )
            Spacer(Modifier.height(12.dp))
            Text("HTTP Port", color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(8.dp))
            FieldBox(
                value = httpText,
                onValueChange = { v ->
                    val digits = v.filter { it.isDigit() }.take(5)
                    httpText = digits
                    digits.toIntOrNull()?.let { port ->
                        if (port in 1..65535) onSettingsChange { it.copy(httpPort = port) }
                    }
                }
            )
            HairlineDivider(Modifier.padding(vertical = 14.dp))

            SwitchSettingRow(
                title = "Per-app proxy",
                checked = settings.perAppProxy,
                onCheckedChange = { v -> onSettingsChange { it.copy(perAppProxy = v) } },
                subtitle = "General: Checked App is proxy, unchecked direct connection; bypass mode: checked app directly connected, unchecked proxy. The option to automatically select the proxy application in the menu"
            )
            if (settings.perAppProxy) {
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onOpenPerApp)
                        .padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = if (settings.perAppSet.isEmpty()) "Choose apps" else "${settings.perAppSet.size} app(s) selected",
                        color = Accent,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Medium
                    )
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = null,
                        tint = Accent,
                        modifier = Modifier.size(24.dp)
                    )
                }
            }
        }
    }
}
