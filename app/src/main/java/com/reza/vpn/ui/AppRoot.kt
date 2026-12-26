package com.reza.vpn.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.reza.vpn.data.AppSettings
import com.reza.vpn.data.Parser
import com.reza.vpn.data.Profile
import com.reza.vpn.data.ProtocolType
import com.reza.vpn.data.Repo
import com.reza.vpn.data.Subscription
import com.reza.vpn.data.SubscriptionFetcher
import com.reza.vpn.ui.components.glass
import com.reza.vpn.ui.screens.ConfigsScreen
import com.reza.vpn.ui.screens.DnsSettingsScreen
import com.reza.vpn.ui.screens.HomeScreen
import com.reza.vpn.ui.screens.LogsScreen
import com.reza.vpn.ui.screens.PerAppScreen
import com.reza.vpn.ui.screens.RouteSettingsScreen
import com.reza.vpn.ui.screens.SettingsScreen
import com.reza.vpn.ui.screens.SpeedTestScreen
import com.reza.vpn.ui.screens.SubscriptionSettingsScreen
import com.reza.vpn.ui.screens.TunnelSettingsScreen
import com.reza.vpn.ui.theme.Bg
import com.reza.vpn.ui.theme.Accent
import com.reza.vpn.ui.theme.GreenPill
import com.reza.vpn.ui.theme.TextSecondary
import com.reza.vpn.ui.theme.TextSoft
import com.reza.vpn.vpn.PingTester
import com.reza.vpn.vpn.VpnController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun AppRoot() {
    val nav = rememberNavController()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val backStack by nav.currentBackStackEntryAsState()
    val route = backStack?.destination?.route ?: "home"

    val profiles by Repo.profiles.collectAsState()
    val subscriptions by Repo.subscriptions.collectAsState()
    val settings by Repo.settings.collectAsState()
    val selectedId by Repo.selectedId.collectAsState()
    val pinging by Repo.pinging.collectAsState()
    val vpnState by VpnController.state.collectAsState()

    var subUpdating by remember { mutableStateOf<Set<String>>(emptySet()) }

    fun toast(msg: String) {
        Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
    }

    fun refreshSubscription(sub: Subscription) {
        if (subUpdating.contains(sub.id)) return
        subUpdating = subUpdating + sub.id
        scope.launch {
            val res = SubscriptionFetcher.fetch(sub, Repo.settings.value, Repo.deviceId)
            subUpdating = subUpdating - sub.id
            if (res.error != null) {
                toast("Subscription failed: ${res.error}")
            } else {
                val report = res.report
                val summary = report.summary()
                if (res.profiles.isEmpty()) {
                    Repo.updateSubscription(
                        sub.copy(
                            lastUpdate = System.currentTimeMillis(),
                            lastSummary = summary,
                            lastSkipped = report.skipped.size
                        )
                    )
                    toast("${sub.name}: $summary")
                } else {
                    Repo.replaceSubscriptionProfiles(sub.id, res.profiles)
                    val info = res.info
                    Repo.updateSubscription(
                        sub.copy(
                            upload = info?.upload ?: sub.upload,
                            download = info?.download ?: sub.download,
                            total = info?.total ?: sub.total,
                            expire = info?.expire ?: sub.expire,
                            lastUpdate = System.currentTimeMillis(),
                            announcement = if (Repo.settings.value.subShowAnnouncements) res.announcement else "",
                            lastSummary = summary,
                            lastSkipped = report.skipped.size
                        )
                    )
                    toast("${sub.name}: $summary")
                }
            }
        }
    }

    fun addSubscription(name: String, url: String) {
        val sub = Subscription(name = name.ifBlank { "Sub" }, url = url.trim())
        Repo.addSubscription(sub)
        refreshSubscription(sub)
    }

    fun importFromText(text: String, sourceLabel: String) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            toast("Clipboard is empty")
            return
        }
        if (trimmed.contains("[Interface]", true) && trimmed.contains("[Peer]", true)) {
            val p = Parser.parseWireGuardConf(trimmed)
            if (p != null) {
                Repo.addProfiles(listOf(p))
                toast("WireGuard config imported")
            } else {
                toast("Invalid WireGuard config")
            }
            return
        }
        val report = Parser.parseContentReport(trimmed)
        if (report.profiles.isNotEmpty()) {
            Repo.addProfiles(report.profiles)
            toast("Imported from $sourceLabel: ${report.summary()}")
            return
        }
        if (Parser.isSubscriptionUrl(trimmed)) {
            val host = Uri.parse(trimmed).host ?: "Subscription"
            addSubscription("Sub_${host.take(6)}", trimmed)
            toast("Subscription added")
        } else {
            toast(
                if (report.skipped.isEmpty()) "No valid config found in $sourceLabel"
                else "Not imported: ${report.summary()}"
            )
        }
    }

    // ───────── QR scanner ─────────
    val qrLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val contents = result.contents
        if (!contents.isNullOrBlank()) {
            importFromText(contents, "QR")
        }
    }
    val scanOptions = remember {
        ScanOptions()
            .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            .setPrompt("Scan a config or subscription QR code")
            .setBeepEnabled(false)
            .setOrientationLocked(true)
            .setBarcodeImageEnabled(false)
    }

    // ───────── WireGuard .conf file picker ─────────
    val wgLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            try {
                val text = context.contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                val name = uri.lastPathSegment?.substringBeforeLast('.').orEmpty().substringAfterLast('/').ifBlank { "WireGuard" }
                if (text.contains("[Interface]", true) && text.contains("[Peer]", true)) {
                    val p = Parser.parseWireGuardConf(text, name = "WG $name")
                    if (p != null) {
                        Repo.addProfiles(listOf(p))
                        toast("WireGuard .conf imported")
                    } else {
                        toast("Invalid WireGuard .conf file")
                    }
                } else {
                    toast("Not a WireGuard .conf file")
                }
            } catch (e: Exception) {
                toast("Failed to read file: ${e.message}")
            }
        }
    }

    // ───────── VPN connect / disconnect ─────────
    fun connectNow() {
        scope.launch {
            val s = Repo.settings.value
            val selected = Repo.selectedProfile()
            if (selected == null) {
                toast("Add a config first")
                VpnController.onError("No config selected")
                return@launch
            }
            var target: Profile = selected
            if (s.smartConnect) {
                toast("Smart Connect: choosing fastest config…")
                val all = Repo.profiles.value.filter { it.protocol != ProtocolType.JSON || it.rawJson.isNotBlank() }
                if (all.isNotEmpty()) {
                    var best: Profile = all.minByOrNull { if (it.ping > 0) it.ping else Long.MAX_VALUE } ?: selected
                    if (best.ping <= 0) {
                        var bestPing = Long.MAX_VALUE
                        for (p in all) {
                            val ms = PingTester.ping(context, p, s.allowInsecure)
                            Repo.setPing(p.id, ms)
                            if (ms > 0 && ms < bestPing) {
                                bestPing = ms
                                best = p
                            }
                        }
                    }
                    target = best
                }
            }
            Repo.selectProfile(target.id)
            VpnController.start(context)
        }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            connectNow()
        } else {
            VpnController.onError("VPN permission denied")
            toast("VPN permission denied")
        }
    }

    val onPower: () -> Unit = {
        when (vpnState.phase) {
            VpnController.Phase.CONNECTED, VpnController.Phase.CONNECTING -> VpnController.stop(context)
            VpnController.Phase.DISCONNECTING -> Unit
            VpnController.Phase.DISCONNECTED -> {
                if (Repo.selectedProfile() == null) {
                    toast("Add a config first")
                } else {
                    val prepare: Intent? = VpnService.prepare(context)
                    if (prepare != null) vpnPermissionLauncher.launch(prepare) else connectNow()
                }
            }
        }
    }

    val goTab: (String) -> Unit = { tab ->
        nav.navigate(tab) {
            popUpTo("home") { saveState = true }
            launchSingleTop = true
            restoreState = true
        }
    }

    val onPing: (Profile) -> Unit = { profile ->
        if (!pinging.contains(profile.id)) {
            scope.launch {
                Repo.setPinging(profile.id, true)
                val ms = PingTester.ping(context, profile, Repo.settings.value.allowInsecure)
                Repo.setPing(profile.id, ms)
                Repo.setPinging(profile.id, false)
            }
        }
    }

    val onPingAll: (List<Profile>) -> Unit = { targets ->
        if (targets.isNotEmpty()) {
            scope.launch {
                toast("Pinging ${targets.size} configs…")
                PingTester.pingAll(
                    context = context,
                    profiles = targets,
                    allowInsecure = Repo.settings.value.allowInsecure,
                    onStart = { Repo.setPinging(it.id, true) },
                    onResult = { p, ms ->
                        Repo.setPing(p.id, ms)
                        Repo.setPinging(p.id, false)
                    }
                )
            }
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Bg)
    ) {
        NavHost(
            navController = nav,
            startDestination = "home",
            modifier = Modifier.fillMaxSize()
        ) {
            composable("home") {
                HomeScreen(
                    state = vpnState,
                    selected = Repo.selectedProfile(),
                    settings = settings,
                    onOpenConfigs = { goTab("configs") },
                    onOpenRoute = { nav.navigate("route") },
                    onSmartConnectChange = { value -> Repo.updateSettings { it.copy(smartConnect = value) } }
                )
            }
            composable("configs") {
                ConfigsScreen(
                    profiles = profiles,
                    subscriptions = subscriptions,
                    settings = settings,
                    selectedId = selectedId,
                    pinging = pinging,
                    subUpdating = subUpdating,
                    onSelect = { p ->
                        Repo.selectProfile(p.id)
                        if (vpnState.isConnected) {
                            toast("Reconnecting with ${p.name}…")
                            VpnController.stop(context)
                            scope.launch {
                                delay(600)
                                VpnController.start(context)
                            }
                        }
                    },
                    onDelete = { p -> Repo.deleteProfile(p.id); toast("Deleted") },
                    onShare = { p ->
                        val send = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_TEXT, p.shareText())
                        }
                        context.startActivity(Intent.createChooser(send, "Share config"))
                    },
                    onPing = onPing,
                    onPingAll = onPingAll,
                    onSortChange = { mode -> Repo.updateSettings { it.copy(sortMode = mode) } },
                    onScanQr = { qrLauncher.launch(scanOptions) },
                    onImportUri = {
                        val clip = context.getSystemService(Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
                        importFromText(clip?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty(), "clipboard")
                    },
                    onImportJson = {
                        val clip = context.getSystemService(Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
                        importFromText(clip?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty(), "clipboard")
                    },
                    onImportWg = { wgLauncher.launch(arrayOf("*/*")) },
                    onAddSubscription = { name, url -> addSubscription(name, url) },
                    onAddManual = { profile -> Repo.addProfiles(listOf(profile)); toast("Config added") },
                    onUpdateAllSubs = {
                        subscriptions.forEach { refreshSubscription(it) }
                        if (subscriptions.isEmpty()) toast("No subscriptions yet")
                    },
                    onRemoveInvalid = {
                        val removed = Repo.removeInvalidProfiles()
                        toast(if (removed > 0) "Removed $removed invalid config(s)" else "No invalid configs")
                    },
                    onRefreshSub = { sub -> refreshSubscription(sub) },
                    onDeleteSub = { sub ->
                        Repo.deleteSubscription(sub.id)
                        toast("Subscription deleted")
                    },
                    onOpenTunnel = { nav.navigate("tunnel") }
                )
            }
            composable("settings") {
                SettingsScreen(
                    settings = settings,
                    deviceId = Repo.deviceId,
                    onLanguageChange = { lang -> Repo.updateSettings { it.copy(language = lang) } },
                    onOpenTunnel = { nav.navigate("tunnel") },
                    onOpenDns = { nav.navigate("dns") },
                    onOpenRoute = { nav.navigate("route") },
                    onOpenSubSettings = { nav.navigate("subsettings") },
                    onOpenSpeedTest = { nav.navigate("speedtest") }
                )
            }
            composable("tunnel") {
                TunnelSettingsScreen(
                    settings = settings,
                    onBack = { nav.popBackStack() },
                    onOpenLogs = { nav.navigate("logs") },
                    onOpenPerApp = { nav.navigate("perapp") },
                    onSettingsChange = { transform -> Repo.updateSettings(transform) }
                )
            }
            composable("dns") {
                DnsSettingsScreen(
                    settings = settings,
                    onBack = { nav.popBackStack() },
                    onSettingsChange = { transform -> Repo.updateSettings(transform) }
                )
            }
            composable("route") {
                RouteSettingsScreen(
                    settings = settings,
                    onBack = { nav.popBackStack() },
                    onSettingsChange = { transform -> Repo.updateSettings(transform) }
                )
            }
            composable("subsettings") {
                SubscriptionSettingsScreen(
                    settings = settings,
                    onBack = { nav.popBackStack() },
                    onSettingsChange = { transform -> Repo.updateSettings(transform) }
                )
            }
            composable("speedtest") {
                SpeedTestScreen(
                    settings = settings,
                    selectedProfile = Repo.selectedProfile(),
                    onBack = { nav.popBackStack() },
                    onSettingsChange = { transform -> Repo.updateSettings(transform) }
                )
            }
            composable("perapp") {
                PerAppScreen(
                    settings = settings,
                    onBack = { nav.popBackStack() },
                    onSettingsChange = { transform -> Repo.updateSettings(transform) }
                )
            }
            composable("logs") {
                LogsScreen(
                    logs = vpnState.logs,
                    onBack = { nav.popBackStack() },
                    onClear = { VpnController.clearLogs() }
                )
            }
        }

        if (route == "home" || route == "configs" || route == "settings") {
            GlassBottomArea(
                currentTab = route,
                connected = vpnState.isConnected,
                busy = vpnState.isBusy,
                onTab = goTab,
                onPower = onPower,
                modifier = Modifier.align(Alignment.BottomCenter)
            )
        }
    }
}

@Composable
private fun GlassBottomArea(
    currentTab: String,
    connected: Boolean,
    busy: Boolean,
    onTab: (String) -> Unit,
    onPower: () -> Unit,
    modifier: Modifier = Modifier
) {
    val barShape = RoundedCornerShape(32.dp)
    Box(
        modifier = modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 12.dp)
            .padding(bottom = 10.dp)
    ) {
        // Glass bar
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 30.dp)
                .clip(barShape)
                .glass(shape = barShape, glow = Accent, glowAlpha = if (connected) 0.22f else 0.13f)
                .padding(start = 20.dp, end = 20.dp, top = 13.dp, bottom = 12.dp)
        ) {
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(if (connected) GreenPill else Color(0xFF6E7881))
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (connected) "Connected" else "Not connected",
                        color = if (connected) Accent else TextSoft,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceEvenly,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    BottomTabItem("Home", Icons.Filled.Home, currentTab == "home") { onTab("home") }
                    BottomTabItem("Configs", Icons.Outlined.Description, currentTab == "configs") { onTab("configs") }
                    BottomTabItem("Settings", Icons.Outlined.Settings, currentTab == "settings") { onTab("settings") }
                }
            }
        }
        // Floating overlapping power button (top-right edge)
        PowerButton(
            connected = connected,
            busy = busy,
            onClick = onPower,
            modifier = Modifier
                .align(Alignment.TopEnd)
                .padding(end = 22.dp)
        )
    }
}

@Composable
private fun BottomTabItem(
    label: String,
    icon: ImageVector,
    selected: Boolean,
    onClick: () -> Unit
) {
    Column(
        modifier = Modifier
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 18.dp, vertical = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Icon(
            imageVector = icon,
            contentDescription = label,
            // v1.0.6 (Reza: «پایینش آبیه سفید باشه بهتره»): selected tab is crisp white, not cyan.
            tint = if (selected) Color.White else TextSecondary,
            modifier = Modifier.size(24.dp)
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = label,
            color = if (selected) Color.White else TextSecondary,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal
        )
    }
}

@Composable
fun PowerButton(
    connected: Boolean,
    busy: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Box(modifier = modifier.size(86.dp), contentAlignment = Alignment.Center) {
        if (connected) {
            Box(
                modifier = Modifier
                    .size(86.dp)
                    .drawBehind {
                        drawCircle(
                            brush = Brush.radialGradient(
                                colors = listOf(Accent.copy(alpha = 0.38f), Color.Transparent),
                                radius = size.minDimension / 2f
                            )
                        )
                    }
            )
        }
        Box(
            modifier = Modifier
                .size(62.dp)
                .clip(CircleShape)
                .glass(shape = CircleShape, glow = Accent, glowAlpha = if (connected) 0.45f else 0.16f)
                .clickable(enabled = !busy, onClick = onClick),
            contentAlignment = Alignment.Center
        ) {
            if (busy) {
                CircularProgressIndicator(
                    color = Accent,
                    strokeWidth = 2.5.dp,
                    modifier = Modifier.size(26.dp)
                )
            } else {
                Icon(
                    imageVector = Icons.Outlined.PowerSettingsNew,
                    contentDescription = "Connect / Disconnect",
                    tint = if (connected) Accent else Color(0xFFE8EDF1),
                    modifier = Modifier.size(30.dp)
                )
            }
        }
    }
}
