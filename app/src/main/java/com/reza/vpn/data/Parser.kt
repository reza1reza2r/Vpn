package com.reza.vpn.data

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import java.net.URLDecoder

/**
 * Pure-JVM parsers for share URIs (vless/vmess/trojan/ss/socks/http/wg), WireGuard .conf files,
 * raw JSON configs, subscription payloads and the `Subscription-Userinfo` header.
 *
 * v1.0.5: `parseContentReport` returns the added profiles AND a list of skipped items with the
 * scheme/reason, so the UI can show "Added: X, Skipped: Y (hy2 ×2, …)".
 */
@OptIn(ExperimentalEncodingApi::class)
object Parser {

    private val SUPPORTED_SCHEMES = listOf(
        "vless://", "vmess://", "trojan://", "ss://", "socks://", "socks5://", "socks4://",
        "http://", "https://", "wg://", "wireguard://"
    )

    private val SUPPORTED_SCHEME_NAMES = setOf(
        "vless", "vmess", "trojan", "ss", "socks", "socks5", "socks4", "http", "https", "wg", "wireguard"
    )

    /** Schemes that show up in real subscriptions but cannot be run by Xray-core. */
    private val UNSUPPORTED_SCHEMES = mapOf(
        "hy2" to "Hysteria2 is not supported by Xray-core",
        "hysteria2" to "Hysteria2 is not supported by Xray-core",
        "hysteria" to "Hysteria is not supported by Xray-core",
        "tuic" to "TUIC is not supported by Xray-core",
        "anytls" to "AnyTLS is not supported by Xray-core",
        "shadowtls" to "ShadowTLS is not supported by Xray-core",
        "ssh" to "SSH is not supported by Xray-core",
        "naive+https" to "NaiveProxy is not supported by Xray-core",
        "naive+http" to "NaiveProxy is not supported by Xray-core",
        "juicity" to "Juicity is not supported by Xray-core",
        "warp" to "Cloudflare WARP is not supported by Xray-core"
    )

    private const val MAX_BASE64_DEPTH = 3

    // ───────────────────────── public API ─────────────────────────

    fun isSupportedUri(text: String): Boolean {
        val t = text.trim()
        return SUPPORTED_SCHEMES.any { t.startsWith(it, ignoreCase = true) }
    }

    /** True when a scanned/clipboard http(s) link should be treated as a subscription URL. */
    fun isSubscriptionUrl(text: String): Boolean {
        val t = text.trim()
        val lower = t.lowercase()
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) return false
        val body = t.substringAfter("://")
        val main = body.substringBefore('#').substringBefore('?')
        if (main.contains("@")) return false // credentials -> proxy URI
        val hostPort = main.substringBefore('/')
        val path = main.substringAfter('/', "")
        val hasPort = if (hostPort.startsWith("[")) hostPort.contains("]:") else hostPort.count { it == ':' } == 1
        if (!hasPort) return true
        return path.isNotBlank()
    }

    /** Parse clipboard / QR payload into zero or more profiles. */
    fun parseContent(text: String, subscriptionId: String = ""): List<Profile> =
        parseContentReport(text, subscriptionId).profiles

    /** Like [parseContent] but also reports every skipped line (scheme + reason). */
    fun parseContentReport(text: String, subscriptionId: String = ""): ImportReport =
        parseContentReportInternal(text, subscriptionId, 0)

    fun parseUri(text: String, subscriptionId: String = ""): Profile? {
        val uri = sanitizeUriLine(text)
        val p = when {
            uri.startsWith("vless://", true) -> parseVless(uri)
            uri.startsWith("vmess://", true) -> parseVmess(uri)
            uri.startsWith("trojan://", true) -> parseTrojan(uri)
            uri.startsWith("ss://", true) -> parseShadowsocks(uri)
            uri.startsWith("socks://", true) || uri.startsWith("socks5://", true) || uri.startsWith("socks4://", true) -> parseSocks(uri)
            uri.startsWith("wg://", true) || uri.startsWith("wireguard://", true) -> parseWireGuardUri(uri)
            uri.startsWith("http://", true) || uri.startsWith("https://", true) -> parseHttp(uri)
            else -> null
        } ?: return null
        return p.copy(subscriptionId = subscriptionId, updatedAt = System.currentTimeMillis())
    }

    // ───────────────────────── subscription content ─────────────────────────

    private fun parseContentReportInternal(text: String, subscriptionId: String, depth: Int): ImportReport {
        val raw = normalizeText(text)
        if (raw.isEmpty()) return ImportReport()

        if (looksLikeWireGuardConf(raw)) {
            val p = parseWireGuardConf(raw)
            return if (p != null) {
                ImportReport(listOf(p.copy(subscriptionId = subscriptionId)))
            } else {
                ImportReport(skipped = listOf(SkippedConfig("wireguard", "invalid WireGuard config")))
            }
        }

        if (raw.startsWith("{") && raw.endsWith("}")) {
            val p = parseJsonConfig(raw)
            return if (p != null) {
                ImportReport(listOf(p.copy(subscriptionId = subscriptionId)))
            } else {
                ImportReport(skipped = listOf(SkippedConfig("json", "invalid JSON config")))
            }
        }

        val profiles = ArrayList<Profile>()
        val skipped = ArrayList<SkippedConfig>()
        val blob = StringBuilder()

        val lines = raw.split('\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith("//") && !it.startsWith(";") }

        for (rawLine in lines) {
            val line = sanitizeUriLine(rawLine)
            if (line.contains("://")) {
                val scheme = line.substringBefore("://").lowercase()
                if (scheme in SUPPORTED_SCHEME_NAMES) {
                    val profile = parseUri(line, subscriptionId)
                    if (profile != null) {
                        profiles.add(profile)
                    } else {
                        skipped.add(SkippedConfig(scheme, "could not parse link"))
                    }
                } else {
                    val reason = UNSUPPORTED_SCHEMES[scheme] ?: "unsupported protocol"
                    skipped.add(SkippedConfig(scheme, reason))
                }
            } else {
                // Could be a base64 subscription body (or line-wrapped base64).
                blob.append(line).append('\n')
            }
        }

        val blobText = blob.toString().trim()
        var decodedAny = false
        if (blobText.isNotEmpty() && depth < MAX_BASE64_DEPTH && looksLikeBase64(blobText)) {
            val decoded = decodeBase64Text(blobText)
            if (decoded != null && decoded != raw) {
                val nested = parseContentReportInternal(decoded, subscriptionId, depth + 1)
                if (nested.profiles.isNotEmpty() || nested.skipped.isNotEmpty()) {
                    decodedAny = nested.profiles.isNotEmpty()
                    profiles.addAll(nested.profiles)
                    skipped.addAll(nested.skipped)
                }
            }
        }

        if (!decodedAny && blobText.isNotEmpty() && profiles.isEmpty() && skipped.isEmpty()) {
            skipped.add(SkippedConfig("base64", "could not decode subscription body"))
        } else if (!decodedAny && blobText.isNotEmpty() && profiles.isNotEmpty()) {
            // Plain subscription with a few non-URI leftovers (e.g. status lines)
            blobText.split('\n').map { it.trim() }.filter { it.isNotEmpty() }.forEach { leftover ->
                skipped.add(SkippedConfig("text", "unrecognized line"))
            }
        }

        if (profiles.isEmpty() && skipped.isEmpty()) {
            skipped.add(SkippedConfig("unknown", "no valid config found"))
        }
        return ImportReport(profiles, skipped)
    }

    private fun normalizeText(text: String): String =
        text.replace("\uFEFF", "")
            .replace("\u200B", "")
            .replace("\r\n", "\n")
            .replace('\r', '\n')
            .trim()

    private fun sanitizeUriLine(line: String): String {
        var s = line.trim()
        if (s.contains("&amp;")) s = s.replace("&amp;", "&")
        if (s.length > 1 && ((s.startsWith("<") && s.endsWith(">")) || (s.startsWith("\"") && s.endsWith("\"")))) {
            s = s.substring(1, s.length - 1).trim()
        }
        return s
    }

    private fun looksLikeWireGuardConf(text: String): Boolean =
        text.contains("[Interface]", ignoreCase = true) && text.contains("[Peer]", ignoreCase = true)

    private fun looksLikeBase64(text: String): Boolean {
        val compact = text.filterNot { it.isWhitespace() }
        if (compact.length < 8) return false
        return compact.all { c ->
            c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '+' || c == '/' || c == '=' || c == '-' || c == '_'
        }
    }

    // ───────────────────────── vless ─────────────────────────

    fun parseVless(uri: String): Profile? {
        val body = uri.substringAfter("://")
        val (beforeFrag, frag) = splitFragment(body)
        val (mainPart, query) = splitQuery(beforeFrag)
        val parsed = parseMain(mainPart, defaultPort = 443) ?: return null
        val q = parseQuery(query)
        val host = parsed.host
        val name = decodeComponent(frag).ifBlank { "$host:${parsed.port}" }
        val type = (q["type"] ?: q["net"] ?: "tcp").lowercase()
        val secRaw = (q["security"] ?: "none").lowercase()
        val security = if (secRaw == "xtls") "tls" else secRaw
        val headerType = decodeComponent(q["headerType"] ?: q["header"] ?: "").lowercase()
        return Profile(
            name = name,
            protocol = ProtocolType.VLESS,
            host = host,
            port = parsed.port,
            uuid = decodeComponent(parsed.userInfo),
            method = decodeComponent(q["encryption"] ?: "none"),
            flow = decodeComponent(q["flow"] ?: ""),
            network = type,
            security = security,
            sni = decodeComponent(q["sni"] ?: q["peer"] ?: ""),
            hostHeader = decodeComponent(q["host"] ?: ""),
            path = decodeComponent(q["path"] ?: ""),
            serviceName = decodeComponent(q["serviceName"] ?: ""),
            mode = decodeComponent(q["mode"] ?: ""),
            authority = decodeComponent(q["authority"] ?: ""),
            fingerprint = decodeComponent(q["fp"] ?: ""),
            publicKey = decodeComponent(q["pbk"] ?: ""),
            shortId = decodeComponent(q["sid"] ?: ""),
            spiderX = decodeComponent(q["spx"] ?: ""),
            alpn = decodeComponent(q["alpn"] ?: ""),
            headerType = if (type == "tcp" && headerType == "http") "http" else "",
            allowInsecure = isTrue(q["allowInsecure"]) || isTrue(q["insecure"]) || isTrue(q["allow_insecure"]),
            // v1.0.8: Xray-core v26 share-link replacements for the removed allowInsecure: pcs/vcn.
            pinnedPeerCertSha256 = param(q, "pcs", "pinnedPeerCertSha256", "pinned_peer_cert_sha256").takeIf { it.isNotBlank() },
            verifyPeerCertByName = param(q, "vcn", "verifyPeerCertByName", "verify_peer_cert_by_name").takeIf { it.isNotBlank() },
            rawUri = uri
        )
    }

    // ───────────────────────── vmess ─────────────────────────

    fun parseVmess(uri: String): Profile? {
        val body = uri.substringAfter("://")
        val payload = body.substringBefore('#').trim()
        val decoded = when {
            payload.startsWith("{") -> payload
            else -> {
                val first = decodeBase64Text(payload)
                if (first != null && first.trim().startsWith("{")) {
                    first
                } else {
                    // Some providers URL-encode the base64 payload
                    val unescaped = decodeComponent(payload)
                    if (unescaped != payload) {
                        decodeBase64Text(unescaped)?.takeIf { it.trim().startsWith("{") } ?: unescaped
                    } else {
                        first ?: ""
                    }
                }
            }
        }
        if (decoded.isBlank()) return null
        val json = try {
            JsonParser.parseString(decoded.trim()).asJsonObject
        } catch (_: Exception) {
            return null
        }
        val host = json.str("add").ifBlank { json.str("address") }
        val portRaw = json.str("port").trim()
        val port = if (portRaw.isBlank()) 443 else (portRaw.toIntOrNull() ?: 0)
        if (host.isBlank() || port <= 0) return null
        val net = json.str("net").ifBlank { "tcp" }.lowercase()
        val tls = json.str("tls").lowercase()
        val headerType = json.str("type").lowercase()
        val hostField = json.str("host")
        val pathField = json.str("path")
        val name = json.str("ps").ifBlank { "$host:$port" }
        val security = when {
            tls == "tls" -> "tls"
            tls == "reality" -> "reality"
            tls == "xtls" -> "tls"
            else -> "none"
        }
        val sni = json.str("sni").ifBlank {
            when {
                net == "ws" || net == "httpupgrade" || net == "xhttp" || net == "h2" || net == "http" -> hostField
                security == "tls" && net != "grpc" && hostField.isNotBlank() -> hostField
                else -> ""
            }
        }
        val mode = json.str("mode").ifBlank { if (net == "grpc") headerType else "" }
        return Profile(
            name = name,
            protocol = ProtocolType.VMESS,
            host = host,
            port = port,
            uuid = json.str("id"),
            alterId = json.str("aid").toIntOrNull() ?: 0,
            method = json.str("scy").ifBlank { "auto" },
            network = net,
            security = security,
            sni = sni,
            hostHeader = if (net == "tcp") {
                if (headerType == "http") hostField else ""
            } else {
                hostField
            },
            path = pathField,
            serviceName = if (net == "grpc") pathField else "",
            mode = if (mode == "none") "" else mode,
            authority = json.str("authority"),
            fingerprint = json.str("fp"),
            alpn = json.str("alpn"),
            headerType = if (net == "tcp" && headerType == "http") "http" else "",
            publicKey = json.str("pbk"),
            shortId = json.str("sid"),
            spiderX = json.str("spx"),
            allowInsecure = isTrue(json.str("allowInsecure")) || isTrue(json.str("skip-cert-verify")) || isTrue(json.str("allow_insecure")),
            pinnedPeerCertSha256 = json.str("pcs").ifBlank { json.str("pinnedPeerCertSha256") }.takeIf { it.isNotBlank() },
            verifyPeerCertByName = json.str("vcn").ifBlank { json.str("verifyPeerCertByName") }.takeIf { it.isNotBlank() },
            rawUri = uri
        )
    }

    // ───────────────────────── trojan ─────────────────────────

    fun parseTrojan(uri: String): Profile? {
        val body = uri.substringAfter("://")
        val (beforeFrag, frag) = splitFragment(body)
        val (mainPart, query) = splitQuery(beforeFrag)
        val parsed = parseMain(mainPart, defaultPort = 443) ?: return null
        val q = parseQuery(query)
        val name = decodeComponent(frag).ifBlank { "${parsed.host}:${parsed.port}" }
        val type = (q["type"] ?: "tcp").lowercase()
        val secRaw = (q["security"] ?: "tls").lowercase()
        val security = if (secRaw == "xtls") "tls" else secRaw
        val headerType = decodeComponent(q["headerType"] ?: q["header"] ?: "").lowercase()
        return Profile(
            name = name,
            protocol = ProtocolType.TROJAN,
            host = parsed.host,
            port = parsed.port,
            password = decodeComponent(parsed.userInfo),
            flow = decodeComponent(q["flow"] ?: ""),
            network = type,
            security = security,
            sni = decodeComponent(q["sni"] ?: q["peer"] ?: ""),
            hostHeader = decodeComponent(q["host"] ?: ""),
            path = decodeComponent(q["path"] ?: ""),
            serviceName = decodeComponent(q["serviceName"] ?: ""),
            mode = decodeComponent(q["mode"] ?: ""),
            authority = decodeComponent(q["authority"] ?: ""),
            fingerprint = decodeComponent(q["fp"] ?: ""),
            publicKey = decodeComponent(q["pbk"] ?: ""),
            shortId = decodeComponent(q["sid"] ?: ""),
            spiderX = decodeComponent(q["spx"] ?: ""),
            alpn = decodeComponent(q["alpn"] ?: ""),
            headerType = if (type == "tcp" && headerType == "http") "http" else "",
            allowInsecure = isTrue(q["allowInsecure"]) || isTrue(q["insecure"]),
            pinnedPeerCertSha256 = param(q, "pcs", "pinnedPeerCertSha256", "pinned_peer_cert_sha256").takeIf { it.isNotBlank() },
            verifyPeerCertByName = param(q, "vcn", "verifyPeerCertByName", "verify_peer_cert_by_name").takeIf { it.isNotBlank() },
            rawUri = uri
        )
    }

    // ───────────────────────── shadowsocks ─────────────────────────

    fun parseShadowsocks(uri: String): Profile? {
        val body = uri.substringAfter("://")
        val (beforeFrag, frag) = splitFragment(body)
        val name = decodeComponent(frag)
        val mainPart = beforeFrag.substringBefore('?')
        val at = mainPart.lastIndexOf('@')
        if (at < 0) {
            // Legacy form: ss://BASE64(method:password@host:port)
            val decoded = decodeBase64Text(mainPart) ?: decodeComponent(mainPart).takeIf { it.contains("@") } ?: return null
            val at2 = decoded.lastIndexOf('@')
            if (at2 < 0) return null
            val cred = decoded.substring(0, at2)
            val hp = splitHostPort(decoded.substring(at2 + 1), defaultPort = 8388) ?: return null
            val (method, password) = splitMethodPassword(cred) ?: return null
            return Profile(
                name = name.ifBlank { "${hp.first}:${hp.second}" },
                protocol = ProtocolType.SHADOWSOCKS,
                host = hp.first,
                port = hp.second,
                method = method,
                password = password,
                security = "none",
                network = "tcp",
                rawUri = uri
            )
        }
        val userInfoPart = mainPart.substring(0, at)
        val hp = splitHostPort(mainPart.substring(at + 1), defaultPort = 8388) ?: return null
        val decodedUi = decodeBase64Text(userInfoPart)?.takeIf { it.contains(":") }
        val cred = decodedUi ?: decodeComponent(userInfoPart)
        val (method, password) = splitMethodPassword(cred) ?: return null
        return Profile(
            name = name.ifBlank { "${hp.first}:${hp.second}" },
            protocol = ProtocolType.SHADOWSOCKS,
            host = hp.first,
            port = hp.second,
            method = method,
            password = password,
            security = "none",
            network = "tcp",
            rawUri = uri
        )
    }

    // ───────────────────────── socks ─────────────────────────

    fun parseSocks(uri: String): Profile? {
        val body = uri.substringAfter("://")
        val (beforeFrag, frag) = splitFragment(body)
        val (mainPart, _) = splitQuery(beforeFrag)
        val parsed = parseMain(mainPart, defaultPort = 1080) ?: return null
        var user = ""
        var pass = ""
        if (parsed.userInfo.isNotBlank()) {
            val decoded = decodeBase64Text(parsed.userInfo)?.takeIf { it.contains(":") }
            val cred = decoded ?: decodeComponent(parsed.userInfo)
            user = cred.substringBefore(':')
            pass = cred.substringAfter(':', "")
        }
        return Profile(
            name = decodeComponent(frag).ifBlank { "${parsed.host}:${parsed.port}" },
            protocol = ProtocolType.SOCKS,
            host = parsed.host,
            port = parsed.port,
            username = user,
            password = pass,
            security = "none",
            network = "tcp",
            rawUri = uri
        )
    }

    // ───────────────────────── http proxy ─────────────────────────

    fun parseHttp(uri: String): Profile? {
        val scheme = uri.substringBefore("://").lowercase()
        val body = uri.substringAfter("://")
        val (beforeFrag, frag) = splitFragment(body)
        val mainPart = beforeFrag.substringBefore('?')
        val parsed = parseMain(mainPart, defaultPort = if (scheme == "https") 443 else 80) ?: return null
        var user = ""
        var pass = ""
        if (parsed.userInfo.isNotBlank()) {
            val cred = decodeComponent(parsed.userInfo)
            user = cred.substringBefore(':')
            pass = cred.substringAfter(':', "")
        }
        return Profile(
            name = decodeComponent(frag).ifBlank { "${parsed.host}:${parsed.port}" },
            protocol = ProtocolType.HTTP,
            host = parsed.host,
            port = parsed.port,
            username = user,
            password = pass,
            security = if (scheme == "https") "tls" else "none",
            network = "tcp",
            rawUri = uri
        )
    }

    // ───────────────────────── WireGuard URI (wg:// / wireguard://) ─────────────────────────

    fun parseWireGuardUri(uri: String): Profile? {
        val body = uri.substringAfter("://")
        val (beforeFrag, frag) = splitFragment(body)
        val (mainPart, query) = splitQuery(beforeFrag)
        val parsed = parseMain(mainPart, defaultPort = 51820) ?: return null
        val q = parseQuery(query)
        val privateKey = decodeComponent(parsed.userInfo)
        val peerPublicKey = param(q, "publickey", "publicKey", "peerpublickey", "peerPublicKey", "pbk", "peerkey", "peer_key")
        if (privateKey.isBlank() || peerPublicKey.isBlank()) return null
        val presharedKey = param(q, "presharedkey", "presharedKey", "psk", "sharedkey")
        val address = param(q, "address", "localaddress", "localAddress", "ip", "addrs", "local_ip")
        val reserved = normalizeReserved(param(q, "reserved"))
        val mtu = param(q, "mtu").toIntOrNull()?.takeIf { it > 0 } ?: 1280
        val keepalive = param(q, "keepalive", "persistentkeepalive", "persistentKeepalive").toIntOrNull() ?: 0
        val dns = param(q, "dns")
        return Profile(
            name = decodeComponent(frag).ifBlank { "WireGuard ${parsed.host}:${parsed.port}" },
            protocol = ProtocolType.WIREGUARD,
            host = parsed.host,
            port = parsed.port,
            privateKey = privateKey.trim(),
            peerPublicKey = peerPublicKey.trim(),
            presharedKey = presharedKey.trim(),
            localAddress = address.split(",", ";").map { it.trim() }.filter { it.isNotEmpty() }.joinToString(",")
                .ifBlank { "172.16.0.2/32" },
            dns = dns.split(",", ";").map { it.trim() }.filter { it.isNotEmpty() }.joinToString(","),
            mtu = mtu,
            keepalive = keepalive,
            reserved = reserved,
            security = "none",
            network = "tcp",
            rawUri = uri
        )
    }

    private fun param(q: Map<String, String>, vararg keys: String): String {
        for (k in keys) {
            val hit = q.entries.firstOrNull { it.key.equals(k, ignoreCase = true) } ?: continue
            return decodeComponent(hit.value)
        }
        return ""
    }

    // ───────────────────────── JSON config ─────────────────────────

    fun parseJsonConfig(raw: String): Profile? {
        val obj = try {
            JsonParser.parseString(raw.trim()).asJsonObject
        } catch (_: Exception) {
            return null
        }
        if (!obj.has("outbounds") && !obj.has("inbounds") && !obj.has("protocol")) return null
        var host = ""
        var port = 0
        var protocol = ProtocolType.JSON
        var name = obj.str("remarks")
        val outbounds = obj.getAsJsonArray("outbounds")
        if (outbounds != null) {
            for (el in outbounds) {
                val ob = el.takeIf { it.isJsonObject }?.asJsonObject ?: continue
                val proto = ob.str("protocol").lowercase()
                if (proto != "freedom" && proto != "blackhole" && proto != "dns") {
                    protocol = when (proto) {
                        "vless" -> ProtocolType.VLESS
                        "vmess" -> ProtocolType.VMESS
                        "trojan" -> ProtocolType.TROJAN
                        "shadowsocks" -> ProtocolType.SHADOWSOCKS
                        "socks" -> ProtocolType.SOCKS
                        "http" -> ProtocolType.HTTP
                        "wireguard" -> ProtocolType.WIREGUARD
                        else -> ProtocolType.JSON
                    }
                    val settings = ob.getAsJsonObject("settings")
                    if (settings != null) {
                        val vnext = settings.getAsJsonArray("vnext")
                        val servers = settings.getAsJsonArray("servers")
                        val peers = settings.getAsJsonArray("peers")
                        val first = vnext?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
                            ?: servers?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
                        if (first != null) {
                            host = first.str("address")
                            port = first.str("port").toIntOrNull() ?: 0
                        } else if (peers != null) {
                            val endpoint = peers.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject?.str("endpoint").orEmpty()
                            if (endpoint.isNotBlank()) {
                                splitHostPort(endpoint)?.let { host = it.first; port = it.second }
                            }
                        }
                    }
                    if (name.isBlank()) name = ob.str("tag")
                    break
                }
            }
        }
        return Profile(
            name = name.ifBlank { if (host.isNotBlank()) "$host:$port" else "JSON config" },
            protocol = protocol,
            host = host,
            port = port,
            rawJson = raw.trim(),
            rawUri = "",
            updatedAt = System.currentTimeMillis()
        )
    }

    // ───────────────────────── WireGuard .conf ─────────────────────────

    fun parseWireGuardConf(text: String, name: String = ""): Profile? {
        var section = ""
        val iface = HashMap<String, String>()
        val peer = HashMap<String, String>()
        for (rawLine in text.lines()) {
            val line = rawLine.trim().replace("\uFEFF", "")
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.substring(1, line.length - 1).trim().lowercase()
                continue
            }
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            val idx = line.indexOf('=')
            if (idx < 0) continue
            val key = line.substring(0, idx).trim().lowercase()
            val value = line.substring(idx + 1).trim()
            when (section) {
                "interface" -> iface[key] = value
                "peer" -> if (!peer.containsKey(key)) peer[key] = value
            }
        }
        val privateKey = iface["privatekey"] ?: return null
        val endpoint = peer["endpoint"] ?: return null
        val (host, port) = splitHostPort(endpoint) ?: return null
        val address = iface["address"].orEmpty()
        val dns = iface["dns"].orEmpty()
        val mtu = iface["mtu"]?.toIntOrNull() ?: 1280
        val keepalive = peer["persistentkeepalive"]?.toIntOrNull() ?: 0
        val reservedRaw = peer["reserved"] ?: iface["reserved"] ?: ""
        return Profile(
            name = name.ifBlank { "WireGuard $host:$port" },
            protocol = ProtocolType.WIREGUARD,
            host = host,
            port = port,
            privateKey = privateKey.trim(),
            peerPublicKey = peer["publickey"].orEmpty().trim(),
            presharedKey = peer["presharedkey"].orEmpty().trim(),
            localAddress = address.split(",").map { it.trim() }.filter { it.isNotEmpty() }.joinToString(","),
            dns = dns.split(",").map { it.trim() }.filter { it.isNotEmpty() }.joinToString(","),
            mtu = mtu,
            keepalive = keepalive,
            reserved = normalizeReserved(reservedRaw),
            security = "none",
            network = "tcp",
            rawUri = text
        )
    }

    private fun normalizeReserved(raw: String): String {
        val t = raw.trim()
        if (t.isEmpty()) return ""
        if (t.contains(",")) return t.split(",").map { it.trim().toIntOrNull() }.filterNotNull().let { nums ->
            if (nums.size == 3) nums.joinToString(",") else ""
        }
        val bytes = decodeBase64Bytes(t)
        if (bytes != null && bytes.size == 3) {
            return bytes.joinToString(",") { (it.toInt() and 0xFF).toString() }
        }
        return ""
    }

    // ───────────────────────── subscription header ─────────────────────────

    /** Parses `upload=123; download=456; total=789; expire=1700000000`. */
    fun parseSubscriptionUserinfo(header: String): SubUserinfo? {
        val h = header.trim()
        if (h.isEmpty()) return null
        var upload = 0L
        var download = 0L
        var total = 0L
        var expire = 0L
        var found = false
        h.split(';', ',').forEach { part ->
            val idx = part.indexOf('=')
            if (idx < 0) return@forEach
            val key = part.substring(0, idx).trim().lowercase()
            val value = part.substring(idx + 1).trim().toLongOrNull() ?: return@forEach
            when (key) {
                "upload" -> { upload = value; found = true }
                "download" -> { download = value; found = true }
                "total" -> { total = value; found = true }
                "expire" -> { expire = value; found = true }
            }
        }
        return if (found) SubUserinfo(upload, download, total, expire) else null
    }

    // ───────────────────────── helpers ─────────────────────────

    private data class MainParts(val userInfo: String, val host: String, val port: Int)

    private fun parseMain(main: String, defaultPort: Int? = null): MainParts? {
        val at = main.lastIndexOf('@')
        val userInfo = if (at >= 0) main.substring(0, at) else ""
        val hostPort = if (at >= 0) main.substring(at + 1) else main
        val hp = splitHostPort(hostPort.substringBefore('/'), defaultPort) ?: return null
        return MainParts(userInfo, hp.first, hp.second)
    }

    private fun splitHostPort(value: String, defaultPort: Int? = null): Pair<String, Int>? {
        val hp = value.trim().substringBefore('/').substringBefore('?')
        if (hp.isEmpty()) return null
        if (hp.startsWith("[")) {
            val end = hp.indexOf(']')
            if (end < 0) return null
            val host = hp.substring(1, end)
            val rest = hp.substring(end + 1)
            if (rest.isBlank()) {
                if (defaultPort != null && defaultPort > 0 && host.isNotBlank()) return host to defaultPort
                return null
            }
            if (!rest.startsWith(":")) return null
            val port = rest.substring(1).toIntOrNull() ?: return null
            if (host.isBlank() || port <= 0) return null
            return host to port
        }
        val idx = hp.lastIndexOf(':')
        if (idx < 0) {
            if (defaultPort != null && defaultPort > 0 && hp.isNotBlank()) return hp to defaultPort
            return null
        }
        val host = hp.substring(0, idx)
        val port = hp.substring(idx + 1).toIntOrNull()
        if (port == null) {
            // Unbracketed IPv6 literal (several colons) without a port
            if (defaultPort != null && defaultPort > 0 && hp.count { it == ':' } > 1) return hp to defaultPort
            return null
        }
        if (host.isBlank() || port <= 0) return null
        return host to port
    }

    private fun splitFragment(body: String): Pair<String, String> {
        val idx = body.indexOf('#')
        return if (idx < 0) body to "" else body.substring(0, idx) to body.substring(idx + 1)
    }

    private fun splitQuery(body: String): Pair<String, String> {
        val idx = body.indexOf('?')
        return if (idx < 0) body to "" else body.substring(0, idx) to body.substring(idx + 1)
    }

    private fun parseQuery(query: String): Map<String, String> {
        if (query.isBlank()) return emptyMap()
        val map = HashMap<String, String>()
        query.split('&').forEach { part ->
            if (part.isBlank()) return@forEach
            val idx = part.indexOf('=')
            if (idx < 0) map[part] = ""
            else map[part.substring(0, idx)] = part.substring(idx + 1)
        }
        return map
    }

    private fun splitMethodPassword(cred: String): Pair<String, String>? {
        val idx = cred.indexOf(':')
        if (idx <= 0) return null
        return cred.substring(0, idx) to cred.substring(idx + 1)
    }

    private fun isTrue(v: String?): Boolean = v == "1" || v.equals("true", ignoreCase = true)

    private fun decodeComponent(s: String): String {
        if (s.isEmpty()) return ""
        return try {
            URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
        } catch (_: Exception) {
            s
        }
    }

    private fun JsonObject.str(key: String): String {
        val el = get(key) ?: return ""
        if (el.isJsonNull) return ""
        return try {
            when {
                el.isJsonPrimitive -> el.asJsonPrimitive.asString
                el.isJsonArray -> el.asJsonArray.mapNotNull { item ->
                    item.takeIf { it.isJsonPrimitive }?.asString
                }.joinToString(",")
                else -> ""
            }
        } catch (_: Exception) {
            ""
        }
    }

    private fun decodeOneBase64(candidate: String): ByteArray? {
        if (candidate.length < 4 || candidate.length % 4 == 1) return null
        val padded = candidate + "=".repeat((4 - candidate.length % 4) % 4)
        return try {
            Base64.Default.decode(padded)
        } catch (_: Exception) {
            null
        }
    }

    private fun decodeBase64Bytes(input: String): ByteArray? {
        val cleaned = input.replace("\uFEFF", "").replace("\u200B", "")
        if (cleaned.isBlank()) return null
        val noWs = cleaned.filterNot { it.isWhitespace() }
        val candidates = ArrayList<String>(4)
        if (noWs.isNotEmpty()) {
            candidates.add(noWs)
            candidates.add(noWs.replace('-', '+').replace('_', '/'))
        }
        // Some pasted share texts lost '+' into a space while base64 keeps spaces nowhere.
        val spaceAsPlus = cleaned.replace("\r", "").replace("\n", "").replace("\t", "").replace(' ', '+')
        if (spaceAsPlus.isNotBlank() && spaceAsPlus != noWs) {
            candidates.add(spaceAsPlus)
            candidates.add(spaceAsPlus.replace('-', '+').replace('_', '/'))
        }
        for (c in candidates) {
            decodeOneBase64(c)?.let { return it }
        }
        return null
    }

    private fun decodeBase64Text(input: String): String? {
        val bytes = decodeBase64Bytes(input) ?: return null
        if (bytes.isEmpty()) return null
        val text = try {
            String(bytes, Charsets.UTF_8)
        } catch (_: Exception) {
            return null
        }
        if (text.any { it == '\uFFFD' }) return null
        // Reject binary garbage: decoded payloads are text (newlines/tabs allowed)
        if (text.any { it != '\n' && it != '\r' && it != '\t' && it.code < 0x20 }) return null
        return text
    }
}
