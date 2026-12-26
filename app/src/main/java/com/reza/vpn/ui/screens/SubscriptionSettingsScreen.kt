package com.reza.vpn.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.reza.vpn.data.AppSettings
import com.reza.vpn.ui.components.BackHeader
import com.reza.vpn.ui.components.HairlineDivider
import com.reza.vpn.ui.components.SectionCard
import com.reza.vpn.ui.components.SelectorText
import com.reza.vpn.ui.components.SwitchSettingRow
import com.reza.vpn.ui.theme.TextPrimary
import com.reza.vpn.ui.theme.TextSoft

private val UA_OPTIONS = listOf("default", "v2rayNG", "v2rayN", "Clash", "Shadowrocket", "Hiddify")

@Composable
fun SubscriptionSettingsScreen(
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
        BackHeader("Subscription Settings", onBack)
        SectionCard(contentPadding = 18.dp) {
            SwitchSettingRow(
                title = "Auto Update",
                checked = settings.subAutoUpdate,
                onCheckedChange = { v -> onSettingsChange { it.copy(subAutoUpdate = v) } }
            )
            HairlineDivider(Modifier.padding(vertical = 12.dp))
            SwitchSettingRow(
                title = "Show Announcements",
                checked = settings.subShowAnnouncements,
                onCheckedChange = { v -> onSettingsChange { it.copy(subShowAnnouncements = v) } }
            )
            HairlineDivider(Modifier.padding(vertical = 12.dp))
            SwitchSettingRow(
                title = "Send HWID",
                checked = settings.subSendHwid,
                onCheckedChange = { v -> onSettingsChange { it.copy(subSendHwid = v) } },
                subtitle = "If enabled, Reza will send X-HWID when requesting subscriptions."
            )
            HairlineDivider(Modifier.padding(vertical = 12.dp))
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "User-Agent",
                        color = TextPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Medium
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "User agent to update the subscription",
                        color = TextSoft,
                        fontSize = 12.5.sp
                    )
                }
                SelectorText(
                    value = settings.subUserAgent,
                    options = UA_OPTIONS,
                    onSelect = { v -> onSettingsChange { it.copy(subUserAgent = v) } }
                )
            }
        }
    }
}
