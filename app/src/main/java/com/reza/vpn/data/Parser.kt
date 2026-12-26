package com.reza.vpn.data

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import java.net.URLDecoder

/**
 * Pure-JVM parsers for share URIs (vless/vmess/trojan/ss/socks/http), WireGuard .conf files,
 * raw JSON configs, subscription payloads and the `Subscription-Userinfo` header.
 */
@OptIn(ExperimentalEncodingApi::class)
object Parser {

    private val SUPPORTED_SCHEMES = listOf(
        "vless://", "vmess://", "trojan://", "ss://", "socks://", "socks5://", "socks4://",
        "http://", "https://"
    )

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
    fun parseContent(text: String, subscriptionId: String = ""): List<Profile> {
        val raw = text.trim()
        if (raw.isEmpty()) return emptyList()

        if (raw.contains("[Interface]", ignoreCase = true) && raw.contains("[Peer]", ignoreCase = true)) {
            val p = parseWireGuardConf(raw)
            return if (p != null) listOf(p.copy(subscriptionId = subscriptionId)) else emptyList()
        }
        if (raw.startsWith("{") && raw.endsWith("}")) {
            val p = parseJsonConfig(raw)
            if (p != null) return listOf(p.copy(subscriptionId = subscriptionId))
        }

        val lines = raw.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
        if (lines.size == 1 && isSupportedUri(lines[0])) {
            parseUri(lines[0])?.let { return listOf(it.copy(subscriptionId = subscriptionId)) }
        }

        // Base64-encoded subscription body (no scheme present)
        if (!raw.contains("://")) {
            val decoded = decodeBase64Text(raw)
            if (decoded != null && decoded.contains("://")) {
                val nested = parseContent(decoded, subscriptionId)
                if (nested.isNotEmpty()) return nested
            }
        }

        val out = ArrayList<Profile>()
        lines.forEach { line ->
            parseUri(line)?.let { out.add(it.copy(subscriptionId = subscriptionId)) }
        }
        return out
    }

    fun parseUri(text: String, subscriptionId: String = ""): Profile? {
        val uri = text.trim()
        val p = when {
            uri.startsWith("vless://", true) -> parseVless(uri)
            uri.startsWith("vmess://", true) -> parseVmess(uri)
            uri.startsWith("trojan://", true) -> parseTrojan(uri)
            uri.startsWith("ss://", true) -> parseShadowsocks(uri)
            uri.startsWith("socks://", true) || uri.startsWith("socks5://", true) || uri.startsWith("socks4://", true) -> parseSocks(uri)
            uri.startsWith("http://", true) || uri.startsWith("https://", true) -> parseHttp(uri)
            else -> null
        } ?: return null
        return p.copy(subscriptionId = subscriptionId, updatedAt = System.currentTimeMillis())
    }

    // ───────────────────────── vless ─────────────────────────

    fun parseVless(uri: String): Profile? {
        val body = uri.substringAfter("://")
        val (beforeFrag, frag) = splitFragment(body)
        val (mainPart, query) = splitQuery(beforeFrag)
        val parsed = parseMain(mainPart) ?: return null
        val q = parseQuery(query)
        val host = parsed.host
        val name = decodeComponent(frag).ifBlank { "$host:${parsed.port}" }
        val type = (q["type"] ?: q["net"] ?: "tcp").lowercase()
        return Profile(
            name = name,
            protocol = ProtocolType.VLESS,
            host = host,
            port = parsed.port,
            uuid = decodeComponent(parsed.userInfo),
            method = decodeComponent(q["encryption"] ?: "none"),
            flow = decodeComponent(q["flow"] ?: ""),
            network = type,
            security = (q["security"] ?: "none").lowercase(),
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
            allowInsecure = isTrue(q["allowInsecure"]) || isTrue(q["insecure"]) || isTrue(q["allow_insecure"]),
            rawUri = uri
        )
    }

    // ───────────────────────── vmess ─────────────────────────

    fun parseVmess(uri: String): Profile? {
        val body = uri.substringAfter("://")
        val payload = body.substringBefore('#')
        val decoded = decodeBase64Text(payload) ?: return null
        val json = try {
            JsonParser.parseString(decoded).asJsonObject
        } catch (_: Exception) {
            return null
        }
        val host = json.str("add").ifBlank { json.str("address") }
        val port = json.str("port").toIntOrNull() ?: 0
        if (host.isBlank() || port <= 0) return null
        val net = json.str("net").ifBlank { "tcp" }.lowercase()
        val tls = json.str("tls").lowercase()
        val headerType = json.str("type").lowercase()
        val hostField = json.str("host")
        val pathField = json.str("path")
        val name = json.str("ps").ifBlank { "$host:$port" }
        return Profile(
            name = name,
            protocol = ProtocolType.VMESS,
            host = host,
            port = port,
            uuid = json.str("id"),
            alterId = json.str("aid").toIntOrNull() ?: 0,
            method = json.str("scy").ifBlank { "auto" },
            network = net,
            security = if (tls == "tls" || tls == "reality") tls else "none",
            sni = json.str("sni").ifBlank { if (net == "ws" || net == "httpupgrade" || net == "xhttp" || net == "h2") hostField else "" },
            hostHeader = if (headerType == "http") hostField else if (net == "tcp") "" else hostField,
            path = pathField,
            serviceName = if (net == "grpc") pathField else "",
            mode = json.str("mode"),
            fingerprint = json.str("fp"),
            alpn = json.str("alpn"),
            allowInsecure = isTrue(json.str("allowInsecure")) || isTrue(json.str("skip-cert-verify")),
            rawUri = uri
        )
    }

    // ───────────────────────── trojan ─────────────────────────

    fun parseTrojan(uri: String): Profile? {
        val body = uri.substringAfter("://")
        val (beforeFrag, frag) = splitFragment(body)
        val (mainPart, query) = splitQuery(beforeFrag)
        val parsed = parseMain(mainPart) ?: return null
        val q = parseQuery(query)
        val name = decodeComponent(frag).ifBlank { "${parsed.host}:${parsed.port}" }
        val type = (q["type"] ?: "tcp").lowercase()
        return Profile(
            name = name,
            protocol = ProtocolType.TROJAN,
            host = parsed.host,
            port = parsed.port,
            password = decodeComponent(parsed.userInfo),
            flow = decodeComponent(q["flow"] ?: ""),
            network = type,
            security = (q["security"] ?: "tls").lowercase(),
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
            allowInsecure = isTrue(q["allowInsecure"]) || isTrue(q["insecure"]),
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
            val decoded = decodeBase64Text(mainPart) ?: return null
            val at2 = decoded.lastIndexOf('@')
            if (at2 < 0) return null
            val cred = decoded.substring(0, at2)
            val hp = splitHostPort(decoded.substring(at2 + 1)) ?: return null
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
        val hp = splitHostPort(mainPart.substring(at + 1)) ?: return null
        val decodedUi = decodeBase64Text(userInfoPart)
        val cred = if (decodedUi != null && decodedUi.contains(":")) decodedUi else decodeComponent(userInfoPart)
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
        val parsed = parseMain(mainPart) ?: return null
        var user = ""
        var pass = ""
        if (parsed.userInfo.isNotBlank()) {
            val decoded = decodeBase64Text(parsed.userInfo)
            val cred = if (decoded != null && decoded.contains(":")) decoded else decodeComponent(parsed.userInfo)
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
        val parsed = parseMain(mainPart) ?: return null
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
            val line = rawLine.trim()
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

    private fun parseMain(main: String): MainParts? {
        val at = main.lastIndexOf('@')
        val userInfo = if (at >= 0) main.substring(0, at) else ""
        val hostPort = if (at >= 0) main.substring(at + 1) else main
        val hp = splitHostPort(hostPort.substringBefore('/')) ?: return null
        return MainParts(userInfo, hp.first, hp.second)
    }

    private fun splitHostPort(value: String): Pair<String, Int>? {
        val hp = value.trim().substringBefore('/').substringBefore('?')
        if (hp.isEmpty()) return null
        if (hp.startsWith("[")) {
            val end = hp.indexOf(']')
            if (end < 0) return null
            val host = hp.substring(1, end)
            val rest = hp.substring(end + 1)
            if (!rest.startsWith(":")) return null
            val port = rest.substring(1).toIntOrNull() ?: return null
            return host to port
        }
        val idx = hp.lastIndexOf(':')
        if (idx < 0) return null
        val host = hp.substring(0, idx)
        val port = hp.substring(idx + 1).toIntOrNull() ?: return null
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
            if (el.isJsonPrimitive) el.asJsonPrimitive.asString else ""
        } catch (_: Exception) {
            ""
        }
    }

    private fun decodeBase64Bytes(input: String): ByteArray? {
        val cleaned = input.trim()
            .replace("\n", "")
            .replace("\r", "")
            .replace(" ", "+")
            .replace('-', '+')
            .replace('_', '/')
        if (cleaned.isEmpty()) return null
        val padded = cleaned + "=".repeat((4 - cleaned.length % 4) % 4)
        return try {
            Base64.Default.decode(padded)
        } catch (_: Exception) {
            null
        }
    }

    private fun decodeBase64Text(input: String): String? {
        val bytes = decodeBase64Bytes(input) ?: return null
        return try {
            val text = String(bytes, Charsets.UTF_8)
            if (text.all { it == '\uFFFD' }) null else text
        } catch (_: Exception) {
            null
        }
    }
}
