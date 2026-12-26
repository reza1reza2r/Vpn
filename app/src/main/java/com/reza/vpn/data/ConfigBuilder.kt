package com.reza.vpn.data

import com.google.gson.JsonArray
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
        val allowInsecure: Boolean = false,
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
                allowInsecure = settings.allowInsecure,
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
        outbounds.add(outbound(profile, options.allowInsecure))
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
    fun buildForMeasure(profile: Profile, allowInsecure: Boolean = false): String {
        if (profile.protocol == ProtocolType.JSON && profile.rawJson.isNotBlank()) {
            val root = try {
                JsonParser.parseString(profile.rawJson).asJsonObject
            } catch (_: Exception) {
                JsonObject()
            }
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
        outbounds.add(outbound(profile, allowInsecure))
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
            addProperty("MTU", opt.mtu)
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

    fun outbound(profile: Profile, allowInsecure: Boolean = false): JsonObject {
        return when (profile.protocol) {
            ProtocolType.VLESS -> vlessOutbound(profile, allowInsecure)
            ProtocolType.VMESS -> vmessOutbound(profile, allowInsecure)
            ProtocolType.TROJAN -> trojanOutbound(profile, allowInsecure)
            ProtocolType.SHADOWSOCKS -> shadowsocksOutbound(profile, allowInsecure)
            ProtocolType.SOCKS -> socksOutbound(profile)
            ProtocolType.HTTP -> httpOutbound(profile, allowInsecure)
            ProtocolType.WIREGUARD -> wireguardOutbound(profile)
            ProtocolType.JSON -> parseRawOutbound(profile.rawJson)
        }
    }

    private fun vlessOutbound(p: Profile, allowInsecure: Boolean): JsonObject {
        val settings = JsonObject().apply {
            add("vnext", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", p.host)
                    addProperty("port", p.port)
                    add("users", JsonArray().apply {
                        add(JsonObject().apply {
                            addProperty("id", p.uuid)
                            addProperty("encryption", p.method.ifBlank { "none" })
                            if (p.flow.isNotBlank()) addProperty("flow", p.flow)
                            addProperty("level", 0)
                        })
                    })
                })
            })
        }
        return proxy("vless", settings, streamSettings(p, allowInsecure))
    }

    private fun vmessOutbound(p: Profile, allowInsecure: Boolean): JsonObject {
        val settings = JsonObject().apply {
            add("vnext", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", p.host)
                    addProperty("port", p.port)
                    add("users", JsonArray().apply {
                        add(JsonObject().apply {
                            addProperty("id", p.uuid)
                            addProperty("alterId", p.alterId)
                            addProperty("security", p.method.ifBlank { "auto" })
                            addProperty("level", 0)
                        })
                    })
                })
            })
        }
        return proxy("vmess", settings, streamSettings(p, allowInsecure))
    }

    private fun trojanOutbound(p: Profile, allowInsecure: Boolean): JsonObject {
        val settings = JsonObject().apply {
            add("servers", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", p.host)
                    addProperty("port", p.port)
                    addProperty("password", p.password)
                    if (p.flow.isNotBlank()) addProperty("flow", p.flow)
                    addProperty("level", 0)
                })
            })
        }
        val eff = if (p.security.isBlank()) p.copy(security = "tls") else p
        return proxy("trojan", settings, streamSettings(eff, allowInsecure))
    }

    private fun shadowsocksOutbound(p: Profile, allowInsecure: Boolean): JsonObject {
        val settings = JsonObject().apply {
            add("servers", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", p.host)
                    addProperty("port", p.port)
                    addProperty("method", p.method)
                    addProperty("password", p.password)
                    addProperty("level", 0)
                })
            })
        }
        return proxy("shadowsocks", settings, streamSettings(p, allowInsecure))
    }

    private fun socksOutbound(p: Profile): JsonObject {
        val settings = JsonObject().apply {
            add("servers", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", p.host)
                    addProperty("port", p.port)
                    if (p.username.isNotBlank()) {
                        add("users", JsonArray().apply {
                            add(JsonObject().apply {
                                addProperty("user", p.username)
                                addProperty("pass", p.password)
                            })
                        })
                    }
                })
            })
        }
        return proxy("socks", settings, null)
    }

    private fun httpOutbound(p: Profile, allowInsecure: Boolean): JsonObject {
        val settings = JsonObject().apply {
            add("servers", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", p.host)
                    addProperty("port", p.port)
                    if (p.username.isNotBlank()) {
                        add("users", JsonArray().apply {
                            add(JsonObject().apply {
                                addProperty("user", p.username)
                                addProperty("pass", p.password)
                            })
                        })
                    }
                })
            })
        }
        val stream = if (p.security.equals("tls", true)) streamSettings(p, allowInsecure) else null
        return proxy("http", settings, stream)
    }

    private fun wireguardOutbound(p: Profile): JsonObject {
        val addresses = splitList(p.localAddress)
        val settings = JsonObject().apply {
            addProperty("secretKey", p.privateKey)
            add("address", JsonArray().apply {
                addresses.forEach { add(it) }
            })
            if (p.reserved.isNotBlank()) {
                add("reserved", JsonArray().apply {
                    splitList(p.reserved).forEach { add(it.toIntOrNull() ?: 0) }
                })
            }
            addProperty("mtu", if (p.mtu > 0) p.mtu else 1280)
            addProperty("noKernelTun", true)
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

    private fun parseRawOutbound(rawJson: String): JsonObject {
        val root = try {
            JsonParser.parseString(rawJson).asJsonObject
        } catch (_: Exception) {
            null
        }
        val outbounds = root?.getAsJsonArray("outbounds")
        if (outbounds != null) {
            for (el in outbounds) {
                val ob = el.takeIf { it.isJsonObject }?.asJsonObject ?: continue
                val proto = ob.get("protocol")?.asString?.lowercase().orEmpty()
                if (proto != "freedom" && proto != "blackhole" && proto != "dns") {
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

    fun streamSettings(p: Profile, allowInsecure: Boolean): JsonObject {
        val network = p.network.ifBlank { "tcp" }.lowercase()
        val ss = JsonObject()
        val effNetwork = if (network == "http") "h2" else network
        ss.addProperty("network", effNetwork)
        var sniExt = ""
        when (effNetwork) {
            "ws" -> {
                val host = p.hostHeader.ifBlank { p.sni }
                sniExt = host
                ss.add("wsSettings", JsonObject().apply {
                    addProperty("path", p.path.ifBlank { "/" })
                    if (host.isNotBlank()) {
                        add("headers", JsonObject().apply { addProperty("Host", host) })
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
                    addProperty("host", host)
                    if (p.mode.isNotBlank()) addProperty("mode", p.mode)
                })
            }
            "h2" -> {
                val host = p.hostHeader.ifBlank { p.sni }
                sniExt = host
                ss.add("httpSettings", JsonObject().apply {
                    add("host", JsonArray().apply {
                        host.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(it) }
                    })
                    addProperty("path", p.path.ifBlank { "/" })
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
                ss.add("tlsSettings", tlsSettings(p, allowInsecure, sniExt))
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

    private fun tlsSettings(p: Profile, allowInsecure: Boolean, sniExt: String): JsonObject =
        JsonObject().apply {
            val sni = effectiveSni(p, sniExt)
            if (sni.isNotBlank()) addProperty("serverName", sni)
            addProperty("allowInsecure", allowInsecure || p.allowInsecure)
            if (p.fingerprint.isNotBlank()) addProperty("fingerprint", p.fingerprint)
            if (p.alpn.isNotBlank()) {
                add("alpn", JsonArray().apply {
                    p.alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(it) }
                })
            }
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
        val outbounds = root.getAsJsonArray("outbounds")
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
