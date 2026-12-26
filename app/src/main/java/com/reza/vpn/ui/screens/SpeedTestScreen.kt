package com.reza.vpn.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.reza.vpn.data.AppSettings
import com.reza.vpn.data.Profile
import com.reza.vpn.ui.components.BackHeader
import com.reza.vpn.ui.components.HairlineDivider
import com.reza.vpn.ui.components.SectionCard
import com.reza.vpn.ui.components.SelectorText
import com.reza.vpn.ui.theme.CardBgHigh
import com.reza.vpn.ui.theme.Accent
import com.reza.vpn.ui.theme.TextPrimary
import com.reza.vpn.ui.theme.TextSecondary
import com.reza.vpn.ui.theme.TextSoft
import com.reza.vpn.vpn.RezaVpnService
import com.reza.vpn.vpn.VpnController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.system.measureTimeMillis

private val WEBSITES = listOf("google", "cloudflare", "gstatic")

private fun websiteUrl(name: String): String = when (name) {
    "cloudflare" -> "http://cp.cloudflare.com/generate_204"
    "gstatic" -> "http://www.gstatic.com/generate_204"
    else -> "https://www.google.com/generate_204"
}

@Composable
fun SpeedTestScreen(
    settings: AppSettings,
    selectedProfile: Profile?,
    onBack: () -> Unit,
    onSettingsChange: ((AppSettings) -> AppSettings) -> Unit
) {
    val scope = rememberCoroutineScope()
    var running by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<String?>(null) }
    var resultOk by remember { mutableStateOf<Boolean?>(null) }

    val connectionDesc = "Tests the full HTTP roundtrip latency through the proxy core to the selected endpoint."
    val tcpDesc = "Opens a direct TCP connection to the selected server and measures the handshake time."

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
            .padding(bottom = 40.dp)
    ) {
        BackHeader("Speed Test", onBack)
        SectionCard(contentPadding = 18.dp) {
            Text("Test Method", color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(CardBgHigh)
                    .padding(4.dp)
            ) {
                MethodTab("Connection", settings.speedMethod == "connection", Modifier.weight(1f)) {
                    onSettingsChange { it.copy(speedMethod = "connection") }
                }
                MethodTab("TCP", settings.speedMethod == "tcp", Modifier.weight(1f)) {
                    onSettingsChange { it.copy(speedMethod = "tcp") }
                }
            }
            Spacer(Modifier.height(10.dp))
            Text(
                text = if (settings.speedMethod == "tcp") tcpDesc else connectionDesc,
                color = TextSoft,
                fontSize = 12.5.sp,
                lineHeight = 17.sp
            )
            HairlineDivider(Modifier.padding(vertical = 14.dp))

            Text(
                text = "Timeout : ${settings.speedTimeout} Seconds",
                color = TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(6.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("1 Sec", color = TextSecondary, fontSize = 13.sp)
                Slider(
                    value = settings.speedTimeout.toFloat(),
                    onValueChange = { v ->
                        val t = v.toInt().coerceIn(1, 10)
                        onSettingsChange { it.copy(speedTimeout = t) }
                    },
                    valueRange = 1f..10f,
                    steps = 8,
                    modifier = Modifier.weight(1f).padding(horizontal = 8.dp),
                    colors = SliderDefaults.colors(
                        thumbColor = Accent,
                        activeTrackColor = Accent,
                        inactiveTrackColor = Color(0xFF2A3036),
                        activeTickColor = Color.Transparent,
                        inactiveTickColor = Color.Transparent
                    )
                )
                Text("10 Sec", color = TextSecondary, fontSize = 13.sp)
            }
            HairlineDivider(Modifier.padding(vertical = 14.dp))

            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "Website",
                    color = TextPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.weight(1f)
                )
                SelectorText(
                    value = settings.speedWebsite,
                    options = WEBSITES,
                    onSelect = { v -> onSettingsChange { it.copy(speedWebsite = v) } }
                )
            }
        }

        Spacer(Modifier.height(16.dp))

        // Run test
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(Accent)
                .clickable(enabled = !running) {
                    if (running) return@clickable
                    val method = settings.speedMethod
                    val timeoutSec = settings.speedTimeout
                    val url = websiteUrl(settings.speedWebsite)
                    running = true
                    result = null
                    resultOk = null
                    scope.launch {
                        val ms: Long = if (method == "tcp") {
                            withContext(Dispatchers.IO) {
                                tcpPing(selectedProfile, timeoutSec * 1000)
                            }
                        } else {
                            withContext(Dispatchers.IO) {
                                try {
                                    if (!VpnController.state.value.isConnected) -2L
                                    else RezaVpnService.activeController?.measureDelay(url) ?: -2L
                                } catch (_: Throwable) {
                                    -1L
                                }
                            }
                        }
                        running = false
                        when {
                            ms == -2L -> {
                                resultOk = false
                                result = "Connect the VPN first to measure the connection delay."
                            }
                            ms > 0 -> {
                                resultOk = true
                                result = if (method == "tcp") {
                                    "TCP ${selectedProfile?.host}:${selectedProfile?.port} → $ms ms"
                                } else {
                                    "${settings.speedWebsite} through ${selectedProfile?.name ?: "proxy"} → $ms ms"
                                }
                            }
                            else -> {
                                resultOk = false
                                result = "Test failed (timeout ${timeoutSec}s). Try another website or config."
                            }
                        }
                    }
                }
                .padding(vertical = 14.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (running) {
                CircularProgressIndicator(color = Color(0xFF0B0D10), strokeWidth = 2.dp, modifier = Modifier.height(18.dp).width(18.dp))
                Spacer(Modifier.width(10.dp))
                Text("Testing…", color = Color(0xFF0B0D10), fontSize = 15.sp, fontWeight = FontWeight.Bold)
            } else {
                Text("Run Speed Test", color = Color(0xFF0B0D10), fontSize = 15.sp, fontWeight = FontWeight.Bold)
            }
        }

        result?.let { text ->
            Spacer(Modifier.height(14.dp))
            SectionCard(contentPadding = 16.dp) {
                Text(
                    text = text,
                    color = if (resultOk == true) Accent else Color(0xFFF0605D),
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium
                )
            }
        }
    }
}

@Composable
private fun MethodTab(label: String, selected: Boolean, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) Color.White else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = if (selected) Color(0xFF0A0D10) else TextSoft,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}

private fun tcpPing(profile: Profile?, timeoutMs: Int): Long {
    if (profile == null || profile.host.isBlank() || profile.port <= 0) return -1L
    val socket = Socket()
    return try {
        val elapsed = measureTimeMillis {
            socket.connect(InetSocketAddress(profile.host, profile.port), timeoutMs)
        }
        elapsed
    } catch (_: Exception) {
        -1L
    } finally {
        try {
            socket.close()
        } catch (_: Exception) {
        }
    }
}
