package com.reza.vpn.ui.screens

import android.content.Intent
import android.net.Uri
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowCircleDown
import androidx.compose.material.icons.filled.ArrowCircleUp
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Send
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.VpnKey
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.reza.vpn.data.AppSettings
import com.reza.vpn.data.Profile
import com.reza.vpn.data.formatDuration
import com.reza.vpn.data.formatTraffic
import com.reza.vpn.ui.components.HairlineDivider
import com.reza.vpn.ui.components.RezaSwitch
import com.reza.vpn.ui.components.SectionCard
import com.reza.vpn.ui.components.SmallPillButton
import com.reza.vpn.ui.theme.TextPrimary
import com.reza.vpn.ui.theme.TextSecondary
import com.reza.vpn.vpn.VpnController
import kotlinx.coroutines.delay

@Composable
fun HomeScreen(
    state: VpnController.State,
    selected: Profile?,
    settings: AppSettings,
    onOpenConfigs: () -> Unit,
    onOpenRoute: () -> Unit,
    onSmartConnectChange: (Boolean) -> Unit
) {
    val context = LocalContext.current
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(state.isConnected, state.connectedAt) {
        while (state.isConnected) {
            now = System.currentTimeMillis()
            delay(1000)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
            .padding(bottom = 180.dp)
    ) {
        Spacer(Modifier.height(14.dp))
        // Title (no Upgrade button, per Reza's request)
        Text(
            text = "Reza",
            color = TextPrimary,
            fontSize = 32.sp,
            fontWeight = FontWeight.Bold
        )
        Spacer(Modifier.height(14.dp))

        // Community (@Reza_S86) + Routing pills
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            SmallPillButton(
                text = "Community",
                icon = {
                    Icon(
                        imageVector = Icons.Filled.Send,
                        contentDescription = null,
                        tint = TextPrimary,
                        modifier = Modifier.size(18.dp)
                    )
                },
                onClick = {
                    try {
                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/Reza_S86")))
                    } catch (_: Exception) {
                    }
                }
            )
            SmallPillButton(
                text = "Routing",
                onClick = onOpenRoute
            )
        }

        Spacer(Modifier.height(18.dp))

        SectionCard(contentPadding = 18.dp) {
            // Selected config row
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onOpenConfigs)
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = Icons.Outlined.VpnKey,
                    contentDescription = null,
                    tint = TextPrimary,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(Modifier.width(14.dp))
                Text(
                    text = selected?.name?.ifBlank { "Unnamed config" } ?: "No config selected",
                    color = TextPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Icon(
                    imageVector = Icons.Filled.ChevronRight,
                    contentDescription = null,
                    tint = TextSecondary,
                    modifier = Modifier.size(22.dp)
                )
            }

            HairlineDivider(Modifier.padding(vertical = 12.dp))

            HomeRow(
                icon = Icons.Outlined.Schedule,
                label = "Duration :",
                value = if (state.isConnected) formatDuration(now - state.connectedAt) else "-"
            )

            HairlineDivider(Modifier.padding(vertical = 12.dp))

            HomeRow(
                icon = Icons.Filled.ArrowCircleUp,
                label = "Upload :",
                value = formatTraffic(state.upload)
            )

            HairlineDivider(Modifier.padding(vertical = 12.dp))

            HomeRow(
                icon = Icons.Filled.ArrowCircleDown,
                label = "Download :",
                value = formatTraffic(state.download)
            )

            HairlineDivider(Modifier.padding(vertical = 12.dp))

            Row(
                modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = Icons.Filled.Bolt,
                    contentDescription = null,
                    tint = TextPrimary,
                    modifier = Modifier.size(22.dp)
                )
                Spacer(Modifier.width(12.dp))
                Text(
                    text = "Smart Connect",
                    color = TextPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Medium
                )
                Spacer(Modifier.width(6.dp))
                Icon(
                    imageVector = Icons.Outlined.Info,
                    contentDescription = "Picks the lowest-ping config automatically when connecting",
                    tint = TextSecondary,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(Modifier.weight(1f))
                RezaSwitch(
                    checked = settings.smartConnect,
                    onCheckedChange = onSmartConnectChange
                )
            }
        }

        state.error?.let { err ->
            Spacer(Modifier.height(14.dp))
            SectionCard(contentPadding = 14.dp) {
                Text(text = "Last error: $err", color = Color(0xFFF0605D), fontSize = 13.sp)
            }
        }
    }
}

@Composable
private fun HomeRow(icon: ImageVector, label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = TextPrimary,
            modifier = Modifier.size(22.dp)
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = label,
            color = TextPrimary,
            fontSize = 16.sp,
            fontWeight = FontWeight.Normal
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = value,
            color = TextPrimary,
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}
