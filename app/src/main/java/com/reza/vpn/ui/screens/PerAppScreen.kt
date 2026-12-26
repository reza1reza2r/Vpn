package com.reza.vpn.ui.screens

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import com.reza.vpn.data.AppSettings
import com.reza.vpn.ui.components.BackHeader
import com.reza.vpn.ui.components.PlainFieldBox
import com.reza.vpn.ui.components.RezaSwitch
import com.reza.vpn.ui.theme.Accent
import com.reza.vpn.ui.theme.TextPrimary
import com.reza.vpn.ui.theme.TextSecondary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun PerAppScreen(
    settings: AppSettings,
    onBack: () -> Unit,
    onSettingsChange: ((AppSettings) -> AppSettings) -> Unit
) {
    val context = LocalContext.current
    val pm = context.packageManager

    val apps = remember {
        try {
            pm.getInstalledApplications(0)
                .filter { info -> info.packageName != context.packageName }
                .sortedBy { info -> pm.getApplicationLabel(info).toString().lowercase() }
        } catch (_: Exception) {
            emptyList()
        }
    }
    var query by remember { mutableStateOf("") }
    val filtered = remember(query, apps) {
        if (query.isBlank()) apps else apps.filter { info ->
            val label = pm.getApplicationLabel(info).toString()
            label.contains(query, ignoreCase = true) || info.packageName.contains(query, ignoreCase = true)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .padding(horizontal = 16.dp)
    ) {
        BackHeader("Per-app proxy", onBack)

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(Color_Tint)
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Bypass mode", color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
                Text(
                    text = if (settings.bypassApps) "Checked apps connect directly, unchecked go through the proxy"
                    else "Checked apps use the proxy, unchecked connect directly",
                    color = TextSecondary,
                    fontSize = 12.sp
                )
            }
            RezaSwitch(
                checked = settings.bypassApps,
                onCheckedChange = { v -> onSettingsChange { it.copy(bypassApps = v) } }
            )
        }

        Spacer(Modifier.height(10.dp))
        Text(
            text = "${settings.perAppSet.size} app(s) selected",
            color = Accent,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium
        )
        Spacer(Modifier.height(8.dp))
        PlainFieldBox(
            value = query,
            onValueChange = { query = it },
            placeholder = "Search apps…"
        )
        Spacer(Modifier.height(8.dp))

        LazyColumn(modifier = Modifier.weight(1f).fillMaxWidth()) {
            items(filtered, key = { it.packageName }) { info ->
                AppRow(
                    info = info,
                    pm = pm,
                    checked = settings.perAppSet.contains(info.packageName),
                    onToggle = { checked ->
                        onSettingsChange { s ->
                            val next = if (checked) s.perAppSet + info.packageName else s.perAppSet - info.packageName
                            s.copy(perAppSet = next)
                        }
                    }
                )
            }
        }
    }
}

private val Color_Tint = androidx.compose.ui.graphics.Color(0xFF1C2126)

@Composable
private fun AppRow(
    info: ApplicationInfo,
    pm: PackageManager,
    checked: Boolean,
    onToggle: (Boolean) -> Unit
) {
    val label = remember(info.packageName) { pm.getApplicationLabel(info).toString() }
    val icon by produceState<ImageBitmap?>(initialValue = null, info.packageName) {
        value = withContext(Dispatchers.IO) {
            try {
                pm.getApplicationIcon(info).toBitmap(96, 96).asImageBitmap()
            } catch (_: Exception) {
                null
            }
        }
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onToggle(!checked) }
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(38.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(androidx.compose.ui.graphics.Color(0xFF1B2127)),
            contentAlignment = Alignment.Center
        ) {
            val bmp = icon
            if (bmp != null) {
                Image(bitmap = bmp, contentDescription = null, modifier = Modifier.size(34.dp))
            } else {
                Text(label.take(1).uppercase(), color = Accent, fontSize = 16.sp, fontWeight = FontWeight.Bold)
            }
        }
        Spacer(Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                color = TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = info.packageName,
                color = TextSecondary,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Checkbox(
            checked = checked,
            onCheckedChange = onToggle,
            colors = CheckboxDefaults.colors(
                checkedColor = Accent,
                checkmarkColor = androidx.compose.ui.graphics.Color(0xFF0B0D10),
                uncheckedColor = TextSecondary
            )
        )
    }
}
