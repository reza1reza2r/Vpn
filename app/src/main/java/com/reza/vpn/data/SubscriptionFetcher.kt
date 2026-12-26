package com.reza.vpn.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

object SubscriptionFetcher {
    data class Result(
        val profiles: List<Profile> = emptyList(),
        val info: SubUserinfo? = null,
        val announcement: String = "",
        val error: String? = null,
        val report: ImportReport = ImportReport()
    )

    fun userAgent(kind: String): String = when (kind) {
        "v2rayNG" -> "v2rayNG/2.4.9"
        "v2rayN" -> "v2rayN/6.0"
        "Clash" -> "ClashMeta/1.18.0"
        "Shadowrocket" -> "Shadowrocket/2.2.0"
        "Hiddify" -> "HiddifyNext/2.0.0"
        else -> "Reza/1.0.0"
    }

    suspend fun fetch(sub: Subscription, settings: AppSettings, deviceId: String): Result = withContext(Dispatchers.IO) {
        var conn: HttpURLConnection? = null
        try {
            val url = URL(sub.url.trim())
            conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 15_000
                readTimeout = 25_000
                instanceFollowRedirects = true
                requestMethod = "GET"
                setRequestProperty("User-Agent", userAgent(settings.subUserAgent))
                setRequestProperty("Accept", "*/*")
                if (settings.subSendHwid) setRequestProperty("X-HWID", deviceId)
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                return@withContext Result(error = "HTTP $code")
            }
            val rawHeader = conn.getHeaderField("Subscription-Userinfo")
                ?: conn.headerFields.entries.firstOrNull { it.key.equals("subscription-userinfo", ignoreCase = true) }
                    ?.value?.firstOrNull()
                ?: ""
            val announcement = conn.getHeaderField("Profile-Announce")
                ?: conn.getHeaderField("Announce")
                ?: ""
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val info = Parser.parseSubscriptionUserinfo(rawHeader)
            val report = Parser.parseContentReport(body, sub.id).let { r ->
                r.copy(profiles = r.profiles.map {
                    it.copy(subscriptionId = sub.id, updatedAt = System.currentTimeMillis())
                })
            }
            Result(profiles = report.profiles, info = info, announcement = announcement, report = report)
        } catch (e: Exception) {
            Result(error = e.message ?: e.javaClass.simpleName)
        } finally {
            try {
                conn?.disconnect()
            } catch (_: Exception) {
            }
        }
    }
}
