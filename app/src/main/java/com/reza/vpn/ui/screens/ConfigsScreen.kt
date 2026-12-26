package com.reza.vpn.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.outlined.AttachFile
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.Sort
import androidx.compose.material.icons.outlined.Speed
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.reza.vpn.data.AppSettings
import com.reza.vpn.data.Profile
import com.reza.vpn.data.ProtocolType
import com.reza.vpn.data.Subscription
import com.reza.vpn.data.daysLeft
import com.reza.vpn.data.formatData
import com.reza.vpn.ui.components.PingBadge
import com.reza.vpn.ui.components.ProtocolStrip
import com.reza.vpn.ui.components.SectionCard
import com.reza.vpn.ui.components.glass
import com.reza.vpn.ui.theme.BorderCol
import com.reza.vpn.ui.theme.BorderSoft
import com.reza.vpn.ui.theme.CardAlt
import com.reza.vpn.ui.theme.CardBg
import com.reza.vpn.ui.theme.Accent
import com.reza.vpn.ui.theme.AccentGradientEnd
import com.reza.vpn.ui.theme.AccentGradientStart
import com.reza.vpn.ui.theme.AccentTint
import com.reza.vpn.ui.theme.RedAccent
import com.reza.vpn.ui.theme.TextPrimary
import com.reza.vpn.ui.theme.TextSecondary
import com.reza.vpn.ui.theme.TextSoft

@Composable
fun ConfigsScreen(
    profiles: List<Profile>,
    subscriptions: List<Subscription>,
    settings: AppSettings,
    selectedId: String?,
    pinging: Set<String>,
    subUpdating: Set<String>,
    onSelect: (Profile) -> Unit,
    onDelete: (Profile) -> Unit,
    onShare: (Profile) -> Unit,
    onPing: (Profile) -> Unit,
    onPingAll: (List<Profile>) -> Unit,
    onSortChange: (String) -> Unit,
    onScanQr: () -> Unit,
    onImportUri: () -> Unit,
    onImportJson: () -> Unit,
    onImportWg: () -> Unit,
    onAddSubscription: (String, String) -> Unit,
    onAddManual: (Profile) -> Unit,
    onUpdateAllSubs: () -> Unit,
    onRemoveInvalid: () -> Unit,
    onRefreshSub: (Subscription) -> Unit,
    onDeleteSub: (Subscription) -> Unit,
    onOpenTunnel: () -> Unit
) {
    var filterSubId by rememberSaveable { mutableStateOf("ALL") }
    var menuOpen by remember { mutableStateOf(false) }
    var showAddSub by remember { mutableStateOf(false) }
    var showManual by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<Profile?>(null) }

    val base = if (filterSubId == "ALL") profiles else profiles.filter { it.subscriptionId == filterSubId }
    val filtered = when (settings.sortMode) {
        "name" -> base.sortedBy { it.name.lowercase() }
        else -> base.sortedWith(
            compareBy({ if (it.ping > 0) it.ping else Long.MAX_VALUE }, { it.name.lowercase() })
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
    ) {
        // ───────── Header: Configs ... [QR] [+] ─────────
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 18.dp, end = 8.dp, top = 14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Configs",
                color = TextPrimary,
                fontSize = 32.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f)
            )
            IconButton(onClick = onScanQr) {
                Icon(
                    imageVector = Icons.Outlined.QrCodeScanner,
                    contentDescription = "Scan QR code",
                    tint = Accent,
                    modifier = Modifier.size(28.dp)
                )
            }
            Box {
                IconButton(onClick = { menuOpen = true }) {
                    Icon(
                        imageVector = Icons.Filled.Add,
                        contentDescription = "Add",
                        tint = Accent,
                        modifier = Modifier.size(30.dp)
                    )
                }
                DropdownMenu(
                    expanded = menuOpen,
                    onDismissRequest = { menuOpen = false },
                    containerColor = CardAlt,
                    modifier = Modifier
                        .width(315.dp)
                        .background(CardAlt)
                ) {
                    MenuAction(Icons.Outlined.ContentCopy, "Import v2ray URI from clipboard") {
                        menuOpen = false
                        onImportUri()
                    }
                    MenuAction(Icons.Outlined.ContentCopy, "Import v2ray JSON from clipboard") {
                        menuOpen = false
                        onImportJson()
                    }
                    MenuAction(Icons.Outlined.AttachFile, "Import WireGuard .conf") {
                        menuOpen = false
                        onImportWg()
                    }
                    MenuAction(Icons.Outlined.Link, "Add Subscription") {
                        menuOpen = false
                        showAddSub = true
                    }
                    MenuAction(Icons.Outlined.Edit, "Add manual config") {
                        menuOpen = false
                        showManual = true
                    }
                    MenuAction(Icons.Filled.Sync, "Update all subscriptions") {
                        menuOpen = false
                        onUpdateAllSubs()
                    }
                    MenuAction(Icons.Outlined.DeleteOutline, "Remove Invalid Configs", tint = RedAccent) {
                        menuOpen = false
                        onRemoveInvalid()
                    }
                }
            }
        }

        // ───────── Sort row ─────────
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            var sortOpen by remember { mutableStateOf(false) }
            Box {
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .clickable { sortOpen = true }
                        .padding(horizontal = 8.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Sort,
                        contentDescription = null,
                        tint = TextSecondary,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (settings.sortMode == "name") "Name" else "Ping",
                        color = TextSoft,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Medium
                    )
                    Icon(
                        imageVector = Icons.Filled.ArrowDropDown,
                        contentDescription = null,
                        tint = TextSecondary,
                        modifier = Modifier.size(22.dp)
                    )
                }
                DropdownMenu(
                    expanded = sortOpen,
                    onDismissRequest = { sortOpen = false },
                    containerColor = CardAlt,
                    modifier = Modifier.background(CardAlt)
                ) {
                    DropdownMenuItem(
                        text = { Text("Ping", color = if (settings.sortMode != "name") Accent else TextPrimary) },
                        onClick = {
                            sortOpen = false
                            onSortChange("ping")
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Name", color = if (settings.sortMode == "name") Accent else TextPrimary) },
                        onClick = {
                            sortOpen = false
                            onSortChange("name")
                        }
                    )
                }
            }
            Spacer(Modifier.weight(1f))
            Text(
                text = "Ping All",
                color = Accent,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .clickable { onPingAll(filtered) }
                    .padding(horizontal = 8.dp, vertical = 8.dp)
            )
            IconButton(onClick = onOpenTunnel) {
                Icon(
                    imageVector = Icons.Outlined.Settings,
                    contentDescription = "Tunnel settings",
                    tint = TextSoft,
                    modifier = Modifier.size(22.dp)
                )
            }
        }

        // ───────── Subscription filter chips ─────────
        LazyRow(
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 2.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            item(key = "chip_all") {
                FilterChip("All", filterSubId == "ALL") { filterSubId = "ALL" }
            }
            items(subscriptions, key = { "chip_${it.id}" }) { sub ->
                FilterChip(sub.name, filterSubId == sub.id) { filterSubId = sub.id }
            }
        }

        // ───────── Subscription info card + config list ─────────
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 10.dp, bottom = 180.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            val selectedSub = subscriptions.firstOrNull { it.id == filterSubId }
            if (selectedSub != null) {
                item(key = "sub_${selectedSub.id}") {
                    SubscriptionCard(
                        sub = selectedSub,
                        count = profiles.count { it.subscriptionId == selectedSub.id },
                        updating = subUpdating.contains(selectedSub.id),
                        onRefresh = { onRefreshSub(selectedSub) },
                        onDelete = { onDeleteSub(selectedSub) }
                    )
                }
            }
            if (filtered.isEmpty()) {
                item(key = "empty") {
                    SectionCard(contentPadding = 18.dp) {
                        Text(
                            text = "No configs yet. Tap + to import a v2ray link, JSON, WireGuard .conf or add a subscription.",
                            color = TextSecondary,
                            fontSize = 14.sp,
                            lineHeight = 20.sp
                        )
                    }
                }
            }
            items(filtered, key = { it.id }) { profile ->
                ConfigCard(
                    profile = profile,
                    selected = profile.id == selectedId,
                    pinging = pinging.contains(profile.id),
                    onClick = { onSelect(profile) },
                    onEdit = { editing = profile },
                    onShare = { onShare(profile) },
                    onDelete = { onDelete(profile) },
                    onPing = { onPing(profile) }
                )
            }
        }
    }

    if (showAddSub) {
        AddSubscriptionDialog(
            onDismiss = { showAddSub = false },
            onAdd = { name, url ->
                showAddSub = false
                onAddSubscription(name, url)
            }
        )
    }
    if (showManual) {
        EditProfileDialog(
            initial = null,
            onDismiss = { showManual = false },
            onSave = { profile ->
                showManual = false
                onAddManual(profile)
            }
        )
    }
    editing?.let { profile ->
        EditProfileDialog(
            initial = profile,
            onDismiss = { editing = null },
            onSave = { updated ->
                editing = null
                onAddManual(updated)
            }
        )
    }
}

@Composable
private fun MenuAction(
    icon: ImageVector,
    text: String,
    tint: Color = TextPrimary,
    onClick: () -> Unit
) {
    DropdownMenuItem(
        text = { Text(text = text, color = tint, fontSize = 15.sp) },
        leadingIcon = {
            Icon(imageVector = icon, contentDescription = null, tint = tint, modifier = Modifier.size(21.dp))
        },
        onClick = onClick
    )
}

@Composable
private fun FilterChip(label: String, selected: Boolean, onClick: () -> Unit) {
    val shape = RoundedCornerShape(50)
    Box(
        modifier = Modifier
            .clip(shape)
            .background(if (selected) AccentTint else Color.Transparent)
            .border(1.dp, if (selected) Color.White.copy(alpha = 0.55f) else BorderSoft, shape)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        Text(
            text = label,
            color = if (selected) Color.White else TextSoft,
            fontSize = 14.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            maxLines = 1
        )
    }
}

@Composable
private fun SubscriptionCard(
    sub: Subscription,
    count: Int,
    updating: Boolean,
    onRefresh: () -> Unit,
    onDelete: () -> Unit
) {
    var menuOpen by remember { mutableStateOf(false) }
    val used = sub.upload + sub.download
    val fraction = if (sub.total > 0) (used.toFloat() / sub.total.toFloat()).coerceIn(0f, 1f) else 0f
    val days = daysLeft(sub.expire)

    SectionCard(contentPadding = 14.dp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(CircleShape)
                    .clickable(enabled = !updating, onClick = onRefresh),
                contentAlignment = Alignment.Center
            ) {
                if (updating) {
                    CircularProgressIndicator(color = Accent, strokeWidth = 2.dp, modifier = Modifier.size(20.dp))
                } else {
                    Icon(
                        imageVector = Icons.Filled.Sync,
                        contentDescription = "Refresh",
                        tint = Accent,
                        modifier = Modifier.size(22.dp)
                    )
                }
            }
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "${sub.name} ($count)",
                    color = TextPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(
                    progress = { fraction },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(5.dp)
                        .clip(RoundedCornerShape(50)),
                    color = Color.White,
                    trackColor = Color(0xFF2A3036)
                )
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = if (sub.total > 0) "${formatData(used)} / ${formatData(sub.total)}" else formatData(used),
                        color = TextSoft,
                        fontSize = 12.5.sp,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        text = days?.let { "$it Days Left" } ?: "- Days Left",
                        color = TextSoft,
                        fontSize = 12.5.sp
                    )
                }
                val summary = sub.lastSummary
                if (!summary.isNullOrBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Last import: $summary",
                        color = if (sub.lastSkipped > 0) Accent else TextSoft,
                        fontSize = 11.5.sp,
                        lineHeight = 15.sp
                    )
                }
            }
            Spacer(Modifier.width(6.dp))
            Box {
                IconButton(onClick = { menuOpen = true }) {
                    Icon(
                        imageVector = Icons.Outlined.MoreVert,
                        contentDescription = "More",
                        tint = TextPrimary,
                        modifier = Modifier.size(22.dp)
                    )
                }
                DropdownMenu(
                    expanded = menuOpen,
                    onDismissRequest = { menuOpen = false },
                    containerColor = CardAlt,
                    modifier = Modifier.background(CardAlt)
                ) {
                    DropdownMenuItem(
                        text = { Text("Update subscription", color = TextPrimary) },
                        onClick = {
                            menuOpen = false
                            onRefresh()
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Delete subscription", color = RedAccent) },
                        onClick = {
                            menuOpen = false
                            onDelete()
                        }
                    )
                }
            }
        }
        if (sub.announcement.isNotBlank()) {
            Spacer(Modifier.height(8.dp))
            Text(text = sub.announcement, color = TextSoft, fontSize = 12.5.sp, lineHeight = 17.sp)
        }
    }
}

@Composable
private fun ConfigCard(
    profile: Profile,
    selected: Boolean,
    pinging: Boolean,
    onClick: () -> Unit,
    onEdit: () -> Unit,
    onShare: () -> Unit,
    onDelete: () -> Unit,
    onPing: () -> Unit
) {
    val shape = RoundedCornerShape(16.dp)
    val background = if (selected) {
        Modifier.background(
            Brush.horizontalGradient(listOf(AccentGradientStart, AccentGradientEnd))
        ).border(1.dp, Color.White.copy(alpha = 0.55f), shape)
    } else {
        Modifier.background(CardBg).border(1.dp, BorderCol, shape)
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(82.dp)
            .clip(shape)
            .then(background)
            .clickable(onClick = onClick)
    ) {
        ProtocolStrip(profile.protocol, Modifier.fillMaxHeight())
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxHeight()
                .padding(start = 14.dp, end = 4.dp, top = 14.dp, bottom = 10.dp)
        ) {
            Text(
                text = profile.name.ifBlank { "Unnamed config" },
                color = TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.clickable(onClick = onPing)
            )
            Spacer(Modifier.weight(1f))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = profile.maskedHost(),
                    color = if (selected) Color(0xFFE5E7EB) else TextSecondary,
                    fontSize = 13.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(6.dp))
                when {
                    pinging -> CircularProgressIndicator(
                        color = Accent,
                        strokeWidth = 2.dp,
                        modifier = Modifier.size(16.dp)
                    )
                    profile.ping >= 0 -> PingBadge(profile.ping)
                }
            }
        }
        Row(
            modifier = Modifier.padding(end = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            CardCircleButton(Icons.Outlined.Edit, "Edit", onEdit)
            CardCircleButton(Icons.Outlined.Share, "Share", onShare)
            CardCircleButton(Icons.Outlined.DeleteOutline, "Delete", onDelete)
        }
    }
}

@Composable
private fun CardCircleButton(icon: ImageVector, label: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .size(36.dp)
            .clip(CircleShape)
            .background(Color(0xCC2D343B))
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = icon,
            contentDescription = label,
            tint = TextPrimary,
            modifier = Modifier.size(18.dp)
        )
    }
}
