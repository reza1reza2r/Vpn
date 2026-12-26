package com.reza.vpn.ui.screens

import android.widget.Toast
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CallSplit
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.DarkMode
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.Speed
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.Info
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.reza.vpn.data.AppSettings
import com.reza.vpn.ui.components.ArrowSettingRow
import com.reza.vpn.ui.components.HairlineDivider
import com.reza.vpn.ui.components.LabelText
import com.reza.vpn.ui.components.SectionCard
import com.reza.vpn.ui.components.SelectorText
import com.reza.vpn.ui.theme.CardAlt
import com.reza.vpn.ui.theme.Accent
import com.reza.vpn.ui.theme.TextPrimary
import com.reza.vpn.ui.theme.TextSecondary
import com.reza.vpn.ui.theme.TextSoft

private val LANGUAGE_VALUES = listOf("auto", "en", "fa")
private val LANGUAGE_LABELS = listOf("Auto", "English", "فارسی")

@Composable
fun SettingsScreen(
    settings: AppSettings,
    deviceId: String,
    onLanguageChange: (String) -> Unit,
    onOpenTunnel: () -> Unit,
    onOpenDns: () -> Unit,
    onOpenRoute: () -> Unit,
    onOpenSubSettings: () -> Unit,
    onOpenSpeedTest: () -> Unit
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    var showAppearance by remember { mutableStateOf(false) }
    var showSubInfo by remember { mutableStateOf(false) }

    val langIndex = LANGUAGE_VALUES.indexOf(settings.language).coerceAtLeast(0)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
            .padding(bottom = 185.dp)
    ) {
        Spacer(Modifier.height(14.dp))
        Text(text = "Settings", color = TextPrimary, fontSize = 32.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(18.dp))

        LabelText("GENERAL")
        Spacer(Modifier.height(8.dp))
        SectionCard(contentPadding = 0.dp) {
            Column(modifier = Modifier.padding(horizontal = 18.dp, vertical = 4.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Language",
                        color = TextPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.weight(1f)
                    )
                    SelectorText(
                        value = LANGUAGE_LABELS[langIndex],
                        options = LANGUAGE_LABELS,
                        onSelect = { label ->
                            val idx = LANGUAGE_LABELS.indexOf(label)
                            if (idx >= 0) onLanguageChange(LANGUAGE_VALUES[idx])
                        }
                    )
                }
                HairlineDivider()

                Column(modifier = Modifier.fillMaxWidth().padding(vertical = 14.dp)) {
                    Text(
                        text = "Device ID",
                        color = TextPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Medium
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(8.dp))
                                .background(Color(0xFFF1F3F5))
                                .padding(horizontal = 12.dp, vertical = 10.dp)
                        ) {
                            Text(
                                text = deviceId,
                                color = Color(0xFF0B0F12),
                                fontSize = 14.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(6.dp))
                        IconButton(onClick = {
                            clipboard.setText(AnnotatedString(deviceId))
                            Toast.makeText(context, "Device ID copied", Toast.LENGTH_SHORT).show()
                        }) {
                            Icon(
                                imageVector = Icons.Outlined.ContentCopy,
                                contentDescription = "Copy device ID",
                                tint = Accent,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "Stays the same if you clear app data or reinstall. A factory reset gives a new one.",
                        color = TextSoft,
                        fontSize = 12.5.sp,
                        lineHeight = 17.sp
                    )
                }
                HairlineDivider()
                ArrowSettingRow(
                    icon = { SettingIcon(Icons.Outlined.DarkMode) },
                    title = "Appearance",
                    onClick = { showAppearance = true }
                )
                HairlineDivider()
                ArrowSettingRow(
                    icon = { SettingIcon(Icons.Outlined.Info) },
                    title = "Subscription Info",
                    onClick = { showSubInfo = true }
                )
                Spacer(Modifier.height(4.dp))
            }
        }

        Spacer(Modifier.height(22.dp))
        LabelText("NETWORK")
        Spacer(Modifier.height(8.dp))
        SectionCard(contentPadding = 0.dp) {
            Column(modifier = Modifier.padding(horizontal = 18.dp)) {
                ArrowSettingRow(
                    icon = { SettingIcon(Icons.Outlined.VerifiedUser) },
                    title = "Tunnel & Proxy",
                    onClick = onOpenTunnel
                )
                HairlineDivider()
                ArrowSettingRow(
                    icon = { SettingIcon(Icons.Outlined.Language) },
                    title = "DNS Settings",
                    onClick = onOpenDns
                )
                HairlineDivider()
                ArrowSettingRow(
                    icon = { SettingIcon(Icons.Outlined.CallSplit) },
                    title = "Route Settings",
                    onClick = onOpenRoute
                )
                HairlineDivider()
                ArrowSettingRow(
                    icon = { SettingIcon(Icons.Outlined.Link) },
                    title = "Subscription Settings",
                    onClick = onOpenSubSettings
                )
                HairlineDivider()
                ArrowSettingRow(
                    icon = { SettingIcon(Icons.Outlined.Speed) },
                    title = "Speed Test",
                    onClick = onOpenSpeedTest
                )
            }
        }
    }

    if (showAppearance) {
        InfoDialog(
            title = "Appearance",
            text = "Dark · obsidian black + frosted white glass (monochrome). The app always uses the dark theme tuned for this device.",
            onDismiss = { showAppearance = false }
        )
    }
    if (showSubInfo) {
        InfoDialog(
            title = "Subscription Info",
            text = "Device ID is sent as X-HWID when Send HWID is enabled. You can change the user agent in Subscription Settings.",
            onDismiss = { showSubInfo = false }
        )
    }
}

@Composable
private fun SettingIcon(icon: ImageVector) {
    Icon(
        imageVector = icon,
        contentDescription = null,
        tint = TextPrimary,
        modifier = Modifier.size(21.dp)
    )
}

@Composable
private fun InfoDialog(title: String, text: String, onDismiss: () -> Unit) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Box(modifier = Modifier.fillMaxWidth().padding(horizontal = 26.dp)) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(20.dp))
                    .background(CardAlt)
                    .padding(20.dp)
            ) {
                Text(title, color = TextPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(10.dp))
                Text(text, color = TextSoft, fontSize = 14.sp, lineHeight = 20.sp)
                Spacer(Modifier.height(14.dp))
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(onClick = onDismiss)
                        .padding(horizontal = 10.dp, vertical = 6.dp)
                        .align(Alignment.End)
                ) {
                    Text("OK", color = Accent, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}
