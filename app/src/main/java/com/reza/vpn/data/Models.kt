package com.reza.vpn.data

import java.util.UUID

enum class ProtocolType(val label: String) {
    VLESS("VLESS"),
    VMESS("VMESS"),
    TROJAN("TROJAN"),
    SHADOWSOCKS("SS"),
    SOCKS("SOCKS"),
    HTTP("HTTP"),
    WIREGUARD("WG"),
    JSON("JSON");

    companion object {
        fun fromName(name: String?): ProtocolType =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: VLESS
    }
}

/**
 * A single connection profile. Used for URI imports (vless/vmess/trojan/ss/socks/http),
 * WireGuard .conf imports and raw JSON configs.
 */
data class Profile(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val protocol: ProtocolType = ProtocolType.VLESS,
    val host: String = "",
    val port: Int = 0,
    // vless/vmess: uuid, trojan/ss: password, socks/http: password
    val uuid: String = "",
    val password: String = "",
    val username: String = "",
    val method: String = "",
    val alterId: Int = 0,
    val flow: String = "",
    val network: String = "tcp",
    val security: String = "none",
    val sni: String = "",
    val hostHeader: String = "",
    val path: String = "",
    val serviceName: String = "",
    val mode: String = "",
    val authority: String = "",
    val fingerprint: String = "",
    val publicKey: String = "",
    val shortId: String = "",
    val spiderX: String = "",
    val alpn: String = "",
    /** tcp header obfuscation, e.g. "http" (vless/vmess `headerType=http`). */
    val headerType: String = "",
    val allowInsecure: Boolean = false,
    // v1.0.8: Xray-core v26 removed TLS `allowInsecure`; these two replace it in TLSConfig.
    // Nullable because profiles persisted before v1.0.8 lack these fields (Gson leaves them null).
    /** `pinnedPeerCertSha256` (share link `pcs`): comma-separated hex SHA-256 certificate pins. */
    val pinnedPeerCertSha256: String? = null,
    /** `verifyPeerCertByName` (share link `vcn`): comma-separated DNS names to verify the cert against. */
    val verifyPeerCertByName: String? = null,
    // WireGuard
    val privateKey: String = "",
    val peerPublicKey: String = "",
    val presharedKey: String = "",
    val localAddress: String = "",
    val dns: String = "",
    val mtu: Int = 1280,
    val reserved: String = "",
    val keepalive: Int = 0,
    // raw JSON config / original URI
    val rawJson: String = "",
    val rawUri: String = "",
    // subscription linkage
    val subscriptionId: String = "",
    // last measured ping in ms (-1 = unknown)
    val ping: Long = -1L,
    val updatedAt: Long = 0L
) {
    fun maskedHost(): String = maskHost(host)

    /** Share text (URI), or the JSON for JSON profiles. */
    fun shareText(): String = when {
        protocol == ProtocolType.JSON && rawJson.isNotBlank() -> rawJson
        rawUri.isNotBlank() -> rawUri
        else -> buildString {
            append(protocol.name.lowercase()).append("://")
            append(uuid.ifBlank { password }).append('@')
            append(host).append(':').append(port)
            if (sni.isNotBlank() || security != "none") append("?security=").append(security)
        }
    }
}

data class Subscription(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val url: String = "",
    val upload: Long = 0L,
    val download: Long = 0L,
    val total: Long = 0L,
    val expire: Long = 0L,
    val lastUpdate: Long = 0L,
    val announcement: String = "",
    // v1.0.5: result of the last import ("Added: X, Skipped: Y (…)"); nullable because older
    // persisted subscriptions predate these fields (Gson bypasses Kotlin defaults).
    val lastSummary: String? = null,
    val lastSkipped: Int = 0
)

data class AppSettings(
    val language: String = "auto",
    val allowInsecure: Boolean = false,
    val enableLocalProxy: Boolean = true,
    val enableIpv6: Boolean = false,
    val preferIpv6: Boolean = false,
    val allowLan: Boolean = false,
    val socksPort: Int = 10808,
    val httpPort: Int = 10809,
    val perAppProxy: Boolean = false,
    val bypassApps: Boolean = false,
    val perAppSet: Set<String> = emptySet(),
    val enableLocalDns: Boolean = true,
    val enableFakeDns: Boolean = false,
    val vpnDns: String = "8.8.8.8",
    val routeMode: String = "bypass_iran",
    val customRules: List<String> = emptyList(),
    val subAutoUpdate: Boolean = true,
    val subShowAnnouncements: Boolean = true,
    val subSendHwid: Boolean = true,
    val subUserAgent: String = "default",
    val speedMethod: String = "connection",
    val speedTimeout: Int = 5,
    val speedWebsite: String = "google",
    val smartConnect: Boolean = false,
    val sortMode: String = "ping"
)

data class SubUserinfo(
    val upload: Long = 0L,
    val download: Long = 0L,
    val total: Long = 0L,
    val expire: Long = 0L
)

/** One subscription/clipboard entry that could not be imported, with scheme and reason. */
data class SkippedConfig(
    val scheme: String = "",
    val reason: String = ""
)

/** Result of parsing a subscription body or clipboard text. */
data class ImportReport(
    val profiles: List<Profile> = emptyList(),
    val skipped: List<SkippedConfig> = emptyList()
) {
    val added: Int get() = profiles.size
    val skippedCount: Int get() = skipped.size

    /** e.g. `Added: 12, Skipped: 3 (hy2 ×2, tuic ×1 — TUIC is not supported by Xray-core)`. */
    fun summary(): String {
        val base = "Added: $added, Skipped: $skippedCount"
        if (skipped.isEmpty()) return base
        val grouped = skipped.groupingBy { it.scheme.ifBlank { "unknown" } }.eachCount()
            .entries.sortedByDescending { it.value }
            .joinToString(", ") { "${it.key} ×${it.value}" }
        val reasons = skipped.map { it.reason }.filter { it.isNotBlank() }.distinct()
        val reason = if (reasons.size == 1) " — ${reasons.first()}" else ""
        return "$base ($grouped$reason)"
    }
}

fun maskHost(host: String): String {
    val h = host.trim().removePrefix("[").removeSuffix("]")
    if (h.isEmpty()) return ""
    if (h.length <= 8) return h
    return h.take(4) + "***" + h.takeLast(4)
}

fun formatTraffic(bytes: Long): String {
    if (bytes <= 0L) return "Zero KB"
    val kb = 1024.0
    val mb = kb * 1024
    val gb = mb * 1024
    return when {
        bytes < kb -> String.format("%.0f B", bytes.toDouble())
        bytes < mb -> String.format("%.1f KB", bytes / kb)
        bytes < gb -> String.format("%.1f MB", bytes / mb)
        else -> String.format("%.2f GB", bytes / gb)
    }
}

fun formatData(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val kb = 1024.0
    val mb = kb * 1024
    val gb = mb * 1024
    val tb = gb * 1024
    return when {
        bytes < kb -> String.format("%.0f B", bytes.toDouble())
        bytes < mb -> String.format("%.1f KB", bytes / kb)
        bytes < gb -> String.format("%.1f MB", bytes / mb)
        bytes < tb -> String.format("%.1f GB", bytes / gb)
        else -> String.format("%.1f TB", bytes / tb)
    }
}

fun daysLeft(expireEpochSec: Long, nowMs: Long = System.currentTimeMillis()): Int? {
    if (expireEpochSec <= 0L) return null
    val diff = expireEpochSec * 1000L - nowMs
    if (diff <= 0L) return 0
    return ((diff + 86_400_000L - 1L) / 86_400_000L).toInt()
}

fun formatDuration(ms: Long): String {
    if (ms <= 0L) return "-"
    val totalSec = ms / 1000L
    val h = totalSec / 3600
    val m = (totalSec % 3600) / 60
    val s = totalSec % 60
    return String.format("%02d:%02d:%02d", h, m, s)
}
