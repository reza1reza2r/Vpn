package com.reza.vpn.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import com.reza.vpn.ui.theme.TextSecondary

@Composable
fun DnsSettingsScreen(
    settings: AppSettings,
    onBack: () -> Unit,
    onSettingsChange: ((AppSettings) -> AppSettings) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
            .padding(bottom = 40.dp)
    ) {
        BackHeader("Settings", onBack)
        SectionCard(contentPadding = 18.dp) {
            SwitchSettingRow(
                title = "Enable local DNS",
                checked = settings.enableLocalDns,
                onCheckedChange = { v -> onSettingsChange { it.copy(enableLocalDns = v) } },
                subtitle = "DNS processed by core's DNS module (Recommended, if need routing Bypassing LAN and mainland address)"
            )
            HairlineDivider(Modifier.padding(vertical = 12.dp))
            SwitchSettingRow(
                title = "Enable fake DNS",
                checked = settings.enableFakeDns,
                onCheckedChange = { v -> onSettingsChange { it.copy(enableFakeDns = v) } },
                subtitle = "local DNS returns fake IP address (faster, but it may not work for some apps)"
            )
            HairlineDivider(Modifier.padding(vertical = 12.dp))
            Text(
                text = "VPN DNS (only IPv4/v6)",
                color = TextSecondary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(10.dp))
            FieldBox(
                value = settings.vpnDns,
                onValueChange = { v -> onSettingsChange { it.copy(vpnDns = v.trim()) } },
                placeholder = "8.8.8.8"
            )
        }
    }
}
