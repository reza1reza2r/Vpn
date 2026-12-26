package com.reza.vpn.data

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/**
 * Builds real Xray-core JSON configs (inbounds: tun + local socks/http proxy, outbound: proxy + direct + block + dns-out,
 * dns and routing rules) from a [Profile] and the user's [AppSettings].
 *
 * Pure JVM (Gson only) so the whole builder is covered by unit tests.
 */
object ConfigBuilder {
    const val TAG_PROXY = "proxy"
    const val TAG_DIRECT = "direct"
    const val TAG_BLOCK = "block"
    const val TAG_DNS = "dns-out"
    const val TUN_TAG = "tun"
    const val SNIFF_OVERRIDE_DEFAULT = "http,tls,quic"

    val DELAY_TEST_URLS = listOf(
        "https://www.google.com/generate_204",
        "http://cp.cloudflare.com/generate_204",
        "http://www.gstatic.com/generate_204"
    )

    data class Options(
        val socksPort: Int = 10808,
        val httpPort: Int = 10809,
        val enableLocalProxy: Boolean = true,
        val allowLan: Boolean = false,
        val enableIpv6: Boolean = false,
        val preferIpv6: Boolean = false,
        val enableLocalDns: Boolean = true,
        val enableFakeDns: Boolean = false,
        val vpnDns: String = "8.8.8.8",
        val routeMode: String = "bypass_iran",
        val includeTun: Boolean = true,
        val mtu: Int = 1500,
        val logLevel: String = "warning",
        val customRules: List<String> = emptyList(),
        // v1.0.5: when geoip.dat / geosite.dat are not on disk, geoip:/geosite: rules are stripped
        // instead of letting Xray-core refuse to start ("failed to open geoip.dat").
        val hasGeoip: Boolean = true,
        val hasGeosite: Boolean = true
    ) {
        companion object {
            fun from(
                settings: AppSettings,
                includeTun: Boolean = true,
                mtu: Int = 1500,
                hasGeoip: Boolean = true,
                hasGeosite: Boolean = true
            ): Options = Options(
                socksPort = settings.socksPort,
                httpPort = settings.httpPort,
                enableLocalProxy = settings.enableLocalProxy,
                allowLan = settings.allowLan,
                enableIpv6 = settings.enableIpv6,
                preferIpv6 = settings.preferIpv6,
                enableLocalDns = settings.enableLocalDns,
                enableFakeDns = settings.enableFakeDns,
                vpnDns = settings.vpnDns,
                routeMode = settings.routeMode,
                includeTun = includeTun,
                mtu = mtu,
                customRules = settings.customRules,
                hasGeoip = hasGeoip,
                hasGeosite = hasGeosite
            )
        }
    }

    // ───────────────────────── full runtime config ─────────────────────────

    fun build(profile: Profile, options: Options = Options()): String {
        if (profile.protocol == ProtocolType.JSON && profile.rawJson.isNotBlank()) {
            return buildFromRawJson(profile.rawJson, options)
        }
        val root = JsonObject()
        root.add("log", JsonObject().apply { addProperty("loglevel", options.logLevel) })
        root.add("stats", JsonObject())
        root.add("policy", policy())
        root.add("inbounds", inbounds(options))
        val outbounds = JsonArray()
        outbounds.add(outbound(profile))
        outbounds.add(directOutbound())
        outbounds.add(blockOutbound())
        outbounds.add(dnsOutbound())
        root.add("outbounds", outbounds)
        root.add("dns", dnsConfig(options))
        if (options.enableFakeDns) {
            root.add("fakedns", JsonObject().apply {
                addProperty("ipPool", "198.18.0.0/15")
                addProperty("poolSize", 65535)
            })
        }
        root.add("routing", routing(options))
        return root.toString()
    }

    /** Minimal config used by `Libv2ray.measureOutboundDelay` for latency tests. */
    fun buildForMeasure(profile: Profile): String {
        if (profile.protocol == ProtocolType.JSON && profile.rawJson.isNotBlank()) {
            val root = try {
                JsonParser.parseString(profile.rawJson).asJsonObject
            } catch (_: Exception) {
                JsonObject()
            }
            migrateRawOutbounds(root)
            stripRemovedTlsFields(root)
            root.remove("inbounds")
            root.add("inbounds", JsonArray())
            root.remove("stats")
            root.remove("routing")
            root.remove("dns")
            root.remove("fakedns")
            return root.toString()
        }
        val root = JsonObject()
        root.add("log", JsonObject().apply { addProperty("loglevel", "warning") })
        root.add("inbounds", JsonArray())
        val outbounds = JsonArray()
        outbounds.add(outbound(profile))
        outbounds.add(directOutbound())
        outbounds.add(blockOutbound())
        root.add("outbounds", outbounds)
        root.add("routing", JsonObject().apply {
            addProperty("domainStrategy", "AsIs")
            add("rules", JsonArray())
        })
        return root.toString()
    }

    // ───────────────────────── inbounds ─────────────────────────

    private fun inbounds(opt: Options): JsonArray {
        val list = JsonArray()
        if (opt.enableLocalProxy) {
            val listen = if (opt.allowLan) "0.0.0.0" else "127.0.0.1"
            list.add(JsonObject().apply {
                addProperty("tag", "socks")
                addProperty("listen", listen)
                addProperty("port", opt.socksPort)
                addProperty("protocol", "socks")
                add("settings", JsonObject().apply {
                    addProperty("auth", "noauth")
                    addProperty("udp", true)
                    addProperty("userLevel", 8)
                })
                add("sniffing", sniffing(opt))
            })
            list.add(JsonObject().apply {
                addProperty("tag", "http")
                addProperty("listen", listen)
                addProperty("port", opt.httpPort)
                addProperty("protocol", "http")
                add("settings", JsonObject().apply { addProperty("userLevel", 8) })
                add("sniffing", sniffing(opt))
            })
        }
        if (opt.includeTun) list.add(tunInbound(opt))
        return list
    }

    private fun tunInbound(opt: Options): JsonObject = JsonObject().apply {
        addProperty("tag", TUN_TAG)
        addProperty("protocol", "tun")
        add("settings", JsonObject().apply {
            addProperty("name", "xray0")
            // Xray-core TunConfig json tag is lowercase `mtu` (infra/conf/tun.go).
            addProperty("mtu", opt.mtu)
            addProperty("userLevel", 8)
        })
        add("sniffing", sniffing(opt))
    }

    private fun sniffing(opt: Options): JsonObject = JsonObject().apply {
        addProperty("enabled", true)
        add("destOverride", JsonArray().apply {
            add("http")
            add("tls")
            add("quic")
            if (opt.enableFakeDns) add("fakedns")
        })
    }

    // ───────────────────────── outbounds ─────────────────────────

    fun outbound(profile: Profile): JsonObject {
        return when (profile.protocol) {
            ProtocolType.VLESS -> vlessOutbound(profile)
            ProtocolType.VMESS -> vmessOutbound(profile)
            ProtocolType.TROJAN -> trojanOutbound(profile)
            ProtocolType.SHADOWSOCKS -> shadowsocksOutbound(profile)
            ProtocolType.SOCKS -> socksOutbound(profile)
            ProtocolType.HTTP -> httpOutbound(profile)
            ProtocolType.WIREGUARD -> wireguardOutbound(profile)
            ProtocolType.JSON -> parseRawOutbound(profile.rawJson)
        }
    }

    // v1.0.6: Xray-core in libv2ray v26.12.22 (commit cb0b20ee851, XTLS/Xray-core PR #7505 + #7599)
    // removed the legacy nested outbound format (`settings.vnext[]` for VLESS/VMess and
    // `settings.servers[]` for Trojan/Shadowsocks/SOCKS/HTTP) and refuses to start when it is
    // present ("The feature HTTP outbound \"settings.servers\" has been removed and migrated to
    // flat \"settings\""). Every proxy outbound below therefore writes the flat schema of the
    // matching struct in infra/conf/*.go of that Xray-core commit:
    //   vless:       address, port, level, email, id, flow, seed, encryption, multiplex, ...
    //   vmess:       address, port, level, email, id, security, experiments, multiplex
    //   trojan:      address, port, level, email, password
    //   shadowsocks: address, port, level, email, method, password
    //   socks:       address, port, level, email, user, pass
    //   http:        address, port, level, email, user, pass, headers

    private fun flatSettings(p: Profile): JsonObject = JsonObject().apply {
        addProperty("address", p.host)
        addProperty("port", p.port)
    }

    private fun vlessOutbound(p: Profile): JsonObject {
        val settings = flatSettings(p).apply {
            addProperty("id", p.uuid)
            addProperty("encryption", p.method.ifBlank { "none" })
            if (p.flow.isNotBlank()) addProperty("flow", p.flow)
        }
        return proxy("vless", settings, streamSettings(p))
    }

    private fun vmessOutbound(p: Profile): JsonObject {
        val settings = flatSettings(p).apply {
            addProperty("id", p.uuid)
            // Xray-core v26 removed `alterId` from the VMess outbound schema (AEAD only).
            addProperty("security", p.method.ifBlank { "auto" })
        }
        return proxy("vmess", settings, streamSettings(p))
    }

    private fun trojanOutbound(p: Profile): JsonObject {
        val settings = flatSettings(p).apply {
            addProperty("password", p.password)
            // The flat TrojanClientConfig schema has no `flow` field (it is only parsed on VLESS).
        }
        val eff = if (p.security.isBlank()) p.copy(security = "tls") else p
        return proxy("trojan", settings, streamSettings(eff))
    }

    private fun shadowsocksOutbound(p: Profile): JsonObject {
        val settings = flatSettings(p).apply {
            addProperty("method", p.method)
            addProperty("password", p.password)
        }
        return proxy("shadowsocks", settings, streamSettings(p))
    }

    private fun socksOutbound(p: Profile): JsonObject {
        val settings = flatSettings(p).apply {
            if (p.username.isNotBlank()) {
                addProperty("user", p.username)
                addProperty("pass", p.password)
            }
        }
        return proxy("socks", settings, null)
    }

    private fun httpOutbound(p: Profile): JsonObject {
        val settings = flatSettings(p).apply {
            if (p.username.isNotBlank()) {
                addProperty("user", p.username)
                addProperty("pass", p.password)
            }
        }
        val stream = if (p.security.equals("tls", true)) streamSettings(p) else null
        return proxy("http", settings, stream)
    }

    private fun wireguardOutbound(p: Profile): JsonObject {
        val addresses = splitList(p.localAddress)
        val settings = JsonObject().apply {
            addProperty("secretKey", p.privateKey)
            add("address", JsonArray().apply {
                addresses.forEach { add(it) }
            })
            // v1.0.7: Xray-core v26 WireGuardConfig.Reserved is []byte, which encoding/json only
            // accepts as a base64 string (not an int array), and Build() rejects anything that
            // is not empty or exactly 3 bytes. Emit base64 only for three valid 0..255 values.
            val reservedBytes = splitList(p.reserved).map { it.toIntOrNull() }
            if (reservedBytes.size == 3 && reservedBytes.all { it != null && it in 0..255 }) {
                addProperty("reserved", base64(reservedBytes.map { it!!.toByte() }))
            }
            addProperty("mtu", if (p.mtu > 0) p.mtu else 1280)
            addProperty("noKernelTun", true)
            // WireGuardConfig.DNS json tag is `remoteDNS` ([]string of IP literals).
            val remoteDns = splitList(p.dns)
            if (remoteDns.isNotEmpty()) {
                add("remoteDNS", JsonArray().apply { remoteDns.forEach { add(it) } })
            }
            add("peers", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("publicKey", p.peerPublicKey)
                    if (p.presharedKey.isNotBlank()) addProperty("preSharedKey", p.presharedKey)
                    val endpoint = if (p.host.contains(':') && !p.host.startsWith("[")) {
                        "[${p.host}]:${p.port}"
                    } else {
                        "${p.host}:${p.port}"
                    }
                    addProperty("endpoint", endpoint)
                    add("allowedIPs", JsonArray().apply {
                        add("0.0.0.0/0")
                        add("::/0")
                    })
                    if (p.keepalive > 0) addProperty("keepAlive", p.keepalive)
                })
            })
        }
        return JsonObject().apply {
            addProperty("tag", TAG_PROXY)
            addProperty("protocol", "wireguard")
            add("settings", settings)
        }
    }

    /** Standard Base64 (with padding), matching what Go's encoding/json expects for []byte. */
    private fun base64(bytes: List<Byte>): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val sb = StringBuilder()
        var i = 0
        while (i < bytes.size) {
            val b0 = bytes[i].toInt() and 0xFF
            val has1 = i + 1 < bytes.size
            val has2 = i + 2 < bytes.size
            val b1 = if (has1) bytes[i + 1].toInt() and 0xFF else 0
            val b2 = if (has2) bytes[i + 2].toInt() and 0xFF else 0
            val triple = (b0 shl 16) or (b1 shl 8) or b2
            sb.append(alphabet[(triple shr 18) and 63])
            sb.append(alphabet[(triple shr 12) and 63])
            sb.append(if (has1) alphabet[(triple shr 6) and 63] else '=')
            sb.append(if (has2) alphabet[triple and 63] else '=')
            i += 3
        }
        return sb.toString()
    }

    private fun parseRawOutbound(rawJson: String): JsonObject {
        val root = try {
            JsonParser.parseString(rawJson).asJsonObject
        } catch (_: Exception) {
            null
        }
        if (root != null) stripRemovedTlsFields(root)
        val outbounds = root?.get("outbounds")?.takeIf { it.isJsonArray }?.asJsonArray
        if (outbounds != null) {
            for (el in outbounds) {
                val ob = el.takeIf { it.isJsonObject }?.asJsonObject ?: continue
                val proto = ob.get("protocol")?.takeIf { it.isJsonPrimitive }?.asString?.lowercase().orEmpty()
                if (proto != "freedom" && proto != "blackhole" && proto != "dns") {
                    // A raw JSON profile may still carry the removed nested vnext[]/servers[] shape.
                    migrateLegacyOutbound(ob)
                    if (!ob.has("tag")) ob.addProperty("tag", TAG_PROXY)
                    return ob
                }
            }
        }
        return JsonObject().apply {
            addProperty("tag", TAG_PROXY)
            addProperty("protocol", "freedom")
        }
    }

    // ───────────────────────── legacy nested outbound migration (v1.0.6) ─────────────────────────

    /** Legacy nested array key that Xray-core v26.12.22 removed for each proxy protocol. */
    private val NESTED_OUTBOUND_KEY = mapOf(
        "vless" to "vnext",
        "vmess" to "vnext",
        "trojan" to "servers",
        "shadowsocks" to "servers",
        "socks" to "servers",
        "http" to "servers"
    )

    /** Flat `settings` fields accepted by the Xray-core v26.12.22 outbound config structs. */
    private val FLAT_OUTBOUND_FIELDS = mapOf(
        "vless" to listOf("address", "port", "level", "email", "id", "flow", "seed", "encryption", "testpre"),
        "vmess" to listOf("address", "port", "level", "email", "id", "security", "experiments"),
        "trojan" to listOf("address", "port", "level", "email", "password"),
        "shadowsocks" to listOf("address", "port", "level", "email", "method", "password"),
        "socks" to listOf("address", "port", "level", "email", "user", "pass"),
        "http" to listOf("address", "port", "level", "email", "user", "pass")
    )

    /**
     * Flattens one legacy nested outbound (`settings.vnext[]` / `settings.servers[]`) into the
     * flat schema in place. Works on both app-generated outbounds and user-supplied raw JSON
     * configs. If a legacy list holds several servers/users, the first entry is kept (the app's
     * profile model is single-server; Xray's flat schema holds one server per outbound).
     *
     * @return true when the outbound was migrated.
     */
    fun migrateLegacyOutbound(ob: JsonObject): Boolean {
        // v1.0.8: Xray-core v26.12.22 refuses `tlsSettings.allowInsecure` with a removed-feature
        // error (migrated to pinnedPeerCertSha256/verifyPeerCertByName), so strip it from every
        // outbound encountered here — whatever its protocol or shape.
        stripRemovedTlsFields(ob)
        val proto = ob.get("protocol")?.takeIf { it.isJsonPrimitive }?.asString?.lowercase() ?: return false
        val listKey = NESTED_OUTBOUND_KEY[proto] ?: return false
        val settings = ob.get("settings")?.takeIf { it.isJsonObject }?.asJsonObject ?: return false
        val nested = settings.get(listKey)?.takeIf { it.isJsonArray }?.asJsonArray ?: return false
        val entry = nested.firstOrNull { it.isJsonObject }?.asJsonObject ?: return false
        val allowed = FLAT_OUTBOUND_FIELDS.getValue(proto)

        val flat = JsonObject()
        for (key in allowed) {
            val v = entry.get(key)
            if (v != null && v.isJsonPrimitive) flat.add(key, v.deepCopy())
        }
        // vnext[].users[0] holds id/flow/encryption/security/level/email for VLESS & VMess;
        // servers[].users[0] holds user/pass for SOCKS & HTTP.
        val user = entry.get("users")?.takeIf { it.isJsonArray }?.asJsonArray
            ?.firstOrNull { it.isJsonObject }?.asJsonObject
        if (user != null) {
            for (key in allowed) {
                if (flat.has(key)) continue
                val v = user.get(key)
                if (v != null && v.isJsonPrimitive) flat.add(key, v.deepCopy())
            }
        }
        if (!flat.has("address") || !flat.has("port")) return false

        settings.remove(listKey)
        for (key in flat.keySet().toList()) {
            if (!settings.has(key)) settings.add(key, flat.get(key).deepCopy())
        }
        return true
    }

    /** Migrates every legacy nested outbound in a raw config's `outbounds` array. Returns count. */
    fun migrateRawOutbounds(root: JsonObject): Int {
        val outbounds = root.get("outbounds")?.takeIf { it.isJsonArray }?.asJsonArray ?: return 0
        var count = 0
        for (el in outbounds) {
            val ob = el.takeIf { it.isJsonObject }?.asJsonObject ?: continue
            if (migrateLegacyOutbound(ob)) count++
        }
        return count
    }

    /**
     * v1.0.8: removes TLS fields that Xray-core v26.12.22 refuses to load.
     *
     * `TLSConfig.Build()` in infra/conf/transport_security.go now returns
     * `The feature "allowInsecure" has been removed and migrated to "pinnedPeerCertSha256"(pcs)
     * and "verifyPeerCertByName"(vcn)` whenever it sees a truthy `allowInsecure`. It is stripped
     * from every `tlsSettings` object anywhere in the config (outbounds, inbounds, nested
     * `downloadSettings`, ...), in place. Returns how many fields were removed.
     */
    fun stripRemovedTlsFields(node: JsonElement): Int {
        var count = 0
        when {
            node.isJsonObject -> {
                val obj = node.asJsonObject
                val tls = obj.get("tlsSettings")?.takeIf { it.isJsonObject }?.asJsonObject
                if (tls != null && tls.has("allowInsecure")) {
                    tls.remove("allowInsecure")
                    count++
                }
                for (key in obj.keySet().toList()) {
                    count += stripRemovedTlsFields(obj.get(key))
                }
            }
            node.isJsonArray -> {
                for (el in node.asJsonArray) count += stripRemovedTlsFields(el)
            }
        }
        return count
    }

    private fun proxy(protocol: String, settings: JsonObject, stream: JsonObject?): JsonObject =
        JsonObject().apply {
            addProperty("tag", TAG_PROXY)
            addProperty("protocol", protocol)
            add("settings", settings)
            if (stream != null) add("streamSettings", stream)
        }

    private fun directOutbound(): JsonObject = JsonObject().apply {
        addProperty("tag", TAG_DIRECT)
        addProperty("protocol", "freedom")
        add("settings", JsonObject())
    }

    private fun blockOutbound(): JsonObject = JsonObject().apply {
        addProperty("tag", TAG_BLOCK)
        addProperty("protocol", "blackhole")
        add("settings", JsonObject())
    }

    private fun dnsOutbound(): JsonObject = JsonObject().apply {
        addProperty("tag", TAG_DNS)
        addProperty("protocol", "dns")
        add("settings", JsonObject().apply { addProperty("nonIPQuery", "skip") })
    }

    // ───────────────────────── stream settings ─────────────────────────

    fun streamSettings(p: Profile): JsonObject {
        val network = p.network.ifBlank { "tcp" }.lowercase()
        val ss = JsonObject()
        // v1.0.8: Xray-core v26.12.22 removed the legacy HTTP (h2/http/h3) and QUIC transports
        // (`TransportProtocol.Build` returns a removed-feature error and points to XHTTP). Map
        // those profiles onto XHTTP stream-one so the core can start and dial; such profiles
        // could not load at all before. Other networks pass through unchanged.
        var legacyHttpTransport = false
        var legacyQuicTransport = false
        val effNetwork = when (network) {
            "http", "h2", "h3" -> { legacyHttpTransport = true; "xhttp" }
            "quic" -> { legacyQuicTransport = true; "xhttp" }
            else -> network
        }
        ss.addProperty("network", effNetwork)
        var sniExt = ""
        when (effNetwork) {
            "ws" -> {
                val host = p.hostHeader.ifBlank { p.sni }
                sniExt = host
                ss.add("wsSettings", JsonObject().apply {
                    addProperty("path", p.path.ifBlank { "/" })
                    if (host.isNotBlank()) {
                        // Xray-core v26 reads the independent `host` field (Host inside `headers` is deprecated).
                        addProperty("host", host)
                    }
                })
            }
            "httpupgrade" -> {
                val host = p.hostHeader.ifBlank { p.sni }
                sniExt = host
                ss.add("httpupgradeSettings", JsonObject().apply {
                    addProperty("path", p.path.ifBlank { "/" })
                    addProperty("host", host)
                })
            }
            "xhttp" -> {
                val host = p.hostHeader.ifBlank { p.sni }
                sniExt = host
                ss.add("xhttpSettings", JsonObject().apply {
                    addProperty("path", p.path.ifBlank { "/" })
                    if (host.isNotBlank()) addProperty("host", host)
                    val mode = when {
                        legacyHttpTransport || legacyQuicTransport -> "stream-one"
                        else -> p.mode.trim().lowercase().takeIf { it in XHTTP_MODES } ?: ""
                    }
                    if (mode.isNotBlank()) addProperty("mode", mode)
                })
            }
            "grpc" -> {
                sniExt = p.authority.ifBlank { p.sni }
                ss.add("grpcSettings", JsonObject().apply {
                    addProperty("serviceName", p.serviceName.ifBlank { p.path.trim('/') })
                    if (p.authority.isNotBlank()) addProperty("authority", p.authority)
                    if (p.mode == "multi") addProperty("multiMode", true)
                })
            }
            "kcp" -> {
                ss.add("kcpSettings", JsonObject().apply {
                    if (p.hostHeader.isNotBlank() && p.hostHeader != "none") {
                        add("header", JsonObject().apply { addProperty("type", p.hostHeader) })
                    }
                })
            }
            "tcp" -> {
                // Null-safe comparison: profiles persisted before v1.0.5 lack this field (Gson leaves it null).
                if ("http".equals(p.headerType, ignoreCase = true)) {
                    // HTTP header obfuscation over plain TCP (vless/vmess `headerType=http`)
                    ss.add("tcpSettings", JsonObject().apply {
                        add("header", JsonObject().apply {
                            addProperty("type", "http")
                            add("request", JsonObject().apply {
                                add("path", JsonArray().apply { add(p.path.ifBlank { "/" }) })
                                if (p.hostHeader.isNotBlank()) {
                                    add("headers", JsonObject().apply {
                                        add("Host", JsonArray().apply {
                                            p.hostHeader.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(it) }
                                        })
                                    })
                                }
                            })
                        })
                    })
                }
            }
        }

        when (p.security.lowercase()) {
            "tls" -> {
                ss.addProperty("security", "tls")
                ss.add("tlsSettings", tlsSettings(p, sniExt, preferH3 = legacyQuicTransport))
            }
            "reality" -> {
                ss.addProperty("security", "reality")
                ss.add("realitySettings", JsonObject().apply {
                    addProperty("serverName", effectiveSni(p, sniExt))
                    addProperty("fingerprint", p.fingerprint.ifBlank { "chrome" })
                    addProperty("publicKey", p.publicKey)
                    addProperty("shortId", p.shortId)
                    addProperty("spiderX", p.spiderX.ifBlank { "/" })
                })
            }
            else -> ss.addProperty("security", "none")
        }
        return ss
    }

    private val XHTTP_MODES = setOf("auto", "packet-up", "stream-up", "stream-one")

    private fun tlsSettings(p: Profile, sniExt: String, preferH3: Boolean = false): JsonObject =
        JsonObject().apply {
            val sni = effectiveSni(p, sniExt)
            if (sni.isNotBlank()) addProperty("serverName", sni)
            // v1.0.8: Xray-core v26.12.22 removed `allowInsecure` (TLSConfig.Build aborts with
            // PrintRemovedFeatureError). Its replacements are pinnedPeerCertSha256 (pcs) and
            // verifyPeerCertByName (vcn); emit each only when non-blank and valid for TLSConfig.
            normalizePinnedPeerCertSha256(p.pinnedPeerCertSha256)?.let { addProperty("pinnedPeerCertSha256", it) }
            normalizeVerifyPeerCertByName(p.verifyPeerCertByName)?.let { addProperty("verifyPeerCertByName", it) }
            if (p.fingerprint.isNotBlank()) addProperty("fingerprint", p.fingerprint)
            // XHTTP over QUIC (H3) is selected when TLS ALPN is exactly "h3".
            val alpn = if (preferH3) "h3" else p.alpn.orEmpty()
            if (alpn.isNotBlank()) {
                add("alpn", JsonArray().apply {
                    alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(it) }
                })
            }
        }

    /**
     * Validates/normalizes `pinnedPeerCertSha256` the way Xray-core v26.12.22 TLSConfig.Build()
     * parses it: comma-separated, spaces trimmed, optional ':' separators removed, each value must
     * hex-decode to exactly 32 bytes (64 hex chars). Invalid entries are dropped and null is
     * returned when nothing valid remains (Xray refuses to start on an invalid pin).
     */
    fun normalizePinnedPeerCertSha256(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val valid = raw.split(',')
            .map { it.trim().replace(":", "") }
            .filter { v -> v.length == 64 && v.all { c -> c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F' } }
            .map { it.lowercase() }
            .distinct()
        return valid.takeIf { it.isNotEmpty() }?.joinToString(",")
    }

    /**
     * Validates `verifyPeerCertByName` (vcn): TLSConfig.Build() splits on ',' and trims each entry,
     * then x509 verifies the leaf certificate against it as a DNS name. Keep usable hostnames
     * (and Xray's special "FromMitM" value); drop anything else.
     */
    fun normalizeVerifyPeerCertByName(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val valid = raw.split(',')
            .map { it.trim() }
            .filter { v ->
                v.isNotEmpty() && v.length <= 253 &&
                    v.all { c -> c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '.' || c == '-' || c == '_' }
            }
            .distinct()
        return valid.takeIf { it.isNotEmpty() }?.joinToString(",")
    }

    private fun effectiveSni(p: Profile, sniExt: String): String {
        if (p.sni.isNotBlank()) return p.sni
        if (sniExt.isNotBlank() && isDomainName(sniExt)) return sniExt
        if (isDomainName(p.host)) return p.host
        return sniExt.ifBlank { p.host }
    }

    private fun isDomainName(s: String): Boolean {
        val t = s.trim()
        if (t.isEmpty() || t.contains(' ') || t.contains('/') || t.contains(':')) return false
        if (t.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) return false
        return t.contains('.')
    }

    // ───────────────────────── dns / routing ─────────────────────────

    private fun policy(): JsonObject = JsonObject().apply {
        add("levels", JsonObject().apply {
            add("8", JsonObject().apply {
                addProperty("handshake", 4)
                addProperty("connIdle", 300)
                addProperty("uplinkOnly", 1)
                addProperty("downlinkOnly", 1)
            })
        })
        add("system", JsonObject().apply {
            addProperty("statsOutboundUplink", true)
            addProperty("statsOutboundDownlink", true)
        })
    }

    private fun dnsConfig(opt: Options): JsonObject {
        val servers = JsonArray()
        if (opt.enableFakeDns) servers.add("fakedns")
        val dnsList = opt.vpnDns.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        val effective = dnsList.ifEmpty { listOf("8.8.8.8") }
        effective.forEach { servers.add(it) }
        return JsonObject().apply {
            add("servers", servers)
            addProperty("queryStrategy", if (opt.preferIpv6) "UseIPv6" else "UseIP")
            add("hosts", JsonObject())
        }
    }

    private fun routing(opt: Options): JsonObject {
        val rules = JsonArray()
        if (opt.enableLocalDns) {
            rules.add(JsonObject().apply {
                addProperty("type", "field")
                add("inboundTag", JsonArray().apply {
                    add("socks")
                    add("http")
                    add(TUN_TAG)
                })
                addProperty("port", "53")
                addProperty("outboundTag", TAG_DNS)
            })
        }
        opt.customRules.forEach { line ->
            parseCustomRule(line)
                ?.let { filterGeoRule(it, opt.hasGeoip, opt.hasGeosite) }
                ?.let { rules.add(it) }
        }
        when (opt.routeMode) {
            "global" -> Unit
            "bypass_lan" -> rules.add(JsonObject().apply {
                addProperty("type", "field")
                add("ip", privateIpArray(opt.hasGeoip))
                addProperty("outboundTag", TAG_DIRECT)
            })
            else -> {
                val ipRule = JsonObject().apply {
                    addProperty("type", "field")
                    add("ip", JsonArray().apply {
                        if (opt.hasGeoip) {
                            add("geoip:ir")
                            add("geoip:private")
                        } else {
                            PRIVATE_CIDRS.forEach { add(it) }
                        }
                    })
                    addProperty("outboundTag", TAG_DIRECT)
                }
                rules.add(ipRule)
            }
        }
        rules.add(JsonObject().apply {
            addProperty("type", "field")
            addProperty("network", "tcp,udp")
            addProperty("outboundTag", TAG_PROXY)
        })
        return JsonObject().apply {
            addProperty("domainStrategy", if (opt.routeMode == "global") "AsIs" else "IPIfNonMatch")
            add("rules", rules)
        }
    }

    /** Literal private-range CIDRs, used when geoip.dat is unavailable so LAN traffic still goes direct. */
    private val PRIVATE_CIDRS = listOf(
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
        "::1/128", "fc00::/7", "fe80::/10"
    )

    private fun privateIpArray(hasGeoip: Boolean): JsonArray = JsonArray().apply {
        if (hasGeoip) {
            add("geoip:private")
        } else {
            PRIVATE_CIDRS.forEach { add(it) }
        }
    }

    /**
     * Removes `geoip:` entries from `ip` and `geosite:` entries from `domain` when the matching
     * geodata file is missing, and drops the rule entirely if nothing is left to match.
     */
    fun filterGeoRule(rule: JsonObject, hasGeoip: Boolean, hasGeosite: Boolean): JsonObject? {
        if (hasGeoip && hasGeosite) return rule
        val copy = rule.deepCopy()
        if (!hasGeoip) {
            val ip = copy.getAsJsonArray("ip")
            if (ip != null) {
                val kept = JsonArray()
                ip.forEach { el ->
                    val s = el.takeIf { it.isJsonPrimitive }?.asString ?: return@forEach
                    if (!s.startsWith("geoip:", ignoreCase = true)) kept.add(s)
                }
                if (kept.size() == 0) copy.remove("ip") else copy.add("ip", kept)
            }
        }
        if (!hasGeosite) {
            val domain = copy.getAsJsonArray("domain")
            if (domain != null) {
                val kept = JsonArray()
                domain.forEach { el ->
                    val s = el.takeIf { it.isJsonPrimitive }?.asString ?: return@forEach
                    if (!s.startsWith("geosite:", ignoreCase = true)) kept.add(s)
                }
                if (kept.size() == 0) copy.remove("domain") else copy.add("domain", kept)
            }
        }
        val hasCondition = listOf("ip", "domain", "port", "network", "inboundTag", "protocol", "source", "user")
            .any { copy.has(it) }
        return if (hasCondition) copy else null
    }

    /** Parses a custom routing rule: JSON object, or `kind:value -> direct|proxy|block`. */
    fun parseCustomRule(line: String): JsonObject? {
        val t = line.trim()
        if (t.isEmpty()) return null
        if (t.startsWith("{")) {
            return try {
                JsonParser.parseString(t).asJsonObject
            } catch (_: Exception) {
                null
            }
        }
        val parts = t.split("->").map { it.trim() }
        val lhs = parts[0]
        val target = if (parts.size > 1) parts[1].lowercase() else "direct"
        val tag = when {
            target.startsWith("prox") -> TAG_PROXY
            target.startsWith("block") -> TAG_BLOCK
            else -> TAG_DIRECT
        }
        val idx = lhs.indexOf(':')
        if (idx <= 0) return null
        val kind = lhs.substring(0, idx).trim().lowercase()
        val value = lhs.substring(idx + 1).trim()
        if (value.isEmpty()) return null
        val o = JsonObject()
        o.addProperty("type", "field")
        when (kind) {
            "domain", "full" -> o.add("domain", JsonArray().apply { add("full:$value") })
            "domain-suffix", "domainsuffix", "suffix" -> o.add("domain", JsonArray().apply { add("domain:$value") })
            "keyword" -> o.add("domain", JsonArray().apply { add("keyword:$value") })
            "ip" -> o.add("ip", JsonArray().apply { add(value) })
            "port" -> o.addProperty("port", value)
            "network" -> o.addProperty("network", value)
            "inbound", "inboundtag" -> o.add("inboundTag", JsonArray().apply { add(value) })
            "protocol" -> o.add("protocol", JsonArray().apply { add(value) })
            else -> return null
        }
        o.addProperty("outboundTag", tag)
        return o
    }

    // ───────────────────────── raw JSON config ─────────────────────────

    fun buildFromRawJson(raw: String, opt: Options): String {
        val root = try {
            JsonParser.parseString(raw).asJsonObject
        } catch (_: Exception) {
            return raw
        }
        if (!root.has("log")) root.add("log", JsonObject().apply { addProperty("loglevel", opt.logLevel) })
        root.add("stats", JsonObject())
        if (!root.has("policy")) {
            root.add("policy", policy())
        } else {
            root.getAsJsonObject("policy")?.let { pol ->
                if (!pol.has("system")) {
                    pol.add("system", JsonObject().apply {
                        addProperty("statsOutboundUplink", true)
                        addProperty("statsOutboundDownlink", true)
                    })
                }
            }
        }
        val inbounds = root.getAsJsonArray("inbounds") ?: JsonArray().also { root.add("inbounds", it) }
        fun hasProtocol(proto: String): Boolean = inbounds.any {
            it.isJsonObject && it.asJsonObject.get("protocol")?.takeIf { p -> p.isJsonPrimitive }?.asString == proto
        }
        if (opt.includeTun && !hasProtocol("tun")) inbounds.add(tunInbound(opt))
        if (opt.enableLocalProxy) {
            if (!hasProtocol("socks")) {
                inbounds.add(JsonObject().apply {
                    addProperty("tag", "socks")
                    addProperty("listen", if (opt.allowLan) "0.0.0.0" else "127.0.0.1")
                    addProperty("port", opt.socksPort)
                    addProperty("protocol", "socks")
                    add("settings", JsonObject().apply {
                        addProperty("auth", "noauth")
                        addProperty("udp", true)
                    })
                    add("sniffing", sniffing(opt))
                })
            }
            if (!hasProtocol("http")) {
                inbounds.add(JsonObject().apply {
                    addProperty("tag", "http")
                    addProperty("listen", if (opt.allowLan) "0.0.0.0" else "127.0.0.1")
                    addProperty("port", opt.httpPort)
                    addProperty("protocol", "http")
                    add("settings", JsonObject())
                    add("sniffing", sniffing(opt))
                })
            }
        }
        // Migrate removed nested outbound shapes (settings.vnext[] / settings.servers[]) of raw configs.
        migrateRawOutbounds(root)
        // Strip the removed tlsSettings.allowInsecure from every streamSettings in the raw config
        // (inbounds included — migrateRawOutbounds only walks the outbounds array).
        stripRemovedTlsFields(root)
        val outbounds = root.get("outbounds")?.takeIf { it.isJsonArray }?.asJsonArray
        if (outbounds != null && outbounds.size() > 0) {
            val first = outbounds[0].takeIf { it.isJsonObject }?.asJsonObject
            if (first != null && !first.has("tag")) first.addProperty("tag", TAG_PROXY)
        }
        if (!root.has("routing")) {
            root.add("routing", JsonObject().apply {
                addProperty("domainStrategy", "AsIs")
                add("rules", JsonArray())
            })
        } else if (!opt.hasGeoip || !opt.hasGeosite) {
            // Raw JSON configs may reference geoip:/geosite: too — strip them when the .dat files are missing.
            root.getAsJsonObject("routing")?.getAsJsonArray("rules")?.let { rules ->
                val filtered = JsonArray()
                rules.forEach { el ->
                    val rule = el.takeIf { it.isJsonObject }?.asJsonObject ?: run { filtered.add(el); return@forEach }
                    filterGeoRule(rule, opt.hasGeoip, opt.hasGeosite)?.let { filtered.add(it) }
                }
                root.getAsJsonObject("routing")?.add("rules", filtered)
            }
        }
        return root.toString()
    }

    // ───────────────────────── helpers ─────────────────────────

    private fun splitList(value: String): List<String> =
        value.split(",", "\n").map { it.trim() }.filter { it.isNotEmpty() }
}
