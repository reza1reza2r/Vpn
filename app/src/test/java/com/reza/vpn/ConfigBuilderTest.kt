package com.reza.vpn

import com.google.gson.JsonParser
import com.reza.vpn.data.ConfigBuilder
import com.reza.vpn.data.Parser
import com.reza.vpn.data.Profile
import com.reza.vpn.data.ProtocolType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigBuilderTest {

    private fun vlessProfile() = Profile(
        name = "VLESS test",
        protocol = ProtocolType.VLESS,
        host = "example.com",
        port = 443,
        uuid = "11111111-2222-3333-4444-555555555555",
        method = "none",
        flow = "xtls-rprx-vision",
        network = "ws",
        security = "tls",
        sni = "cdn.example.com",
        hostHeader = "cdn.example.com",
        path = "/ws",
        fingerprint = "chrome",
        alpn = "h2"
    )

    @Test
    fun buildsFullVlessConfigWithTunInbound() {
        val json = ConfigBuilder.build(vlessProfile(), ConfigBuilder.Options())
        val root = JsonParser.parseString(json).asJsonObject

        // inbounds: socks + http + tun
        val inbounds = root.getAsJsonArray("inbounds")
        assertEquals(3, inbounds.size())
        val tun = inbounds.first { it.asJsonObject.get("protocol").asString == "tun" }.asJsonObject
        assertEquals("xray0", tun.getAsJsonObject("settings").get("name").asString)
        assertEquals(1500, tun.getAsJsonObject("settings").get("mtu").asInt)
        assertEquals("tun", tun.get("tag").asString)
        assertTrue(tun.getAsJsonObject("sniffing").get("enabled").asBoolean)

        // proxy outbound
        val outbounds = root.getAsJsonArray("outbounds")
        val tags = outbounds.map { it.asJsonObject.get("tag").asString }
        assertEquals(listOf("proxy", "direct", "block", "dns-out"), tags)
        val proxy = outbounds[0].asJsonObject
        assertEquals("vless", proxy.get("protocol").asString)
        // v1.0.6: Xray-core v26.12.22 requires flat outbound settings (no `vnext` array).
        val settings = proxy.getAsJsonObject("settings")
        assertFalse(settings.has("vnext"))
        assertEquals("example.com", settings.get("address").asString)
        assertEquals(443, settings.get("port").asInt)
        assertEquals("11111111-2222-3333-4444-555555555555", settings.get("id").asString)
        assertEquals("none", settings.get("encryption").asString)
        assertEquals("xtls-rprx-vision", settings.get("flow").asString)

        val stream = proxy.getAsJsonObject("streamSettings")
        assertEquals("ws", stream.get("network").asString)
        assertEquals("tls", stream.get("security").asString)
        val ws = stream.getAsJsonObject("wsSettings")
        assertEquals("/ws", ws.get("path").asString)
        assertEquals("cdn.example.com", ws.get("host").asString)
        assertFalse(ws.has("headers"))
        val tls = stream.getAsJsonObject("tlsSettings")
        assertEquals("cdn.example.com", tls.get("serverName").asString)
        assertEquals("chrome", tls.get("fingerprint").asString)
        // v1.0.8: Xray-core v26 rejects `allowInsecure` as a removed feature; never emit it.
        assertFalse(tls.has("allowInsecure"))

        // stats + policy enabled for traffic counters
        assertTrue(root.has("stats"))
        val system = root.getAsJsonObject("policy").getAsJsonObject("system")
        assertTrue(system.get("statsOutboundUplink").asBoolean)
        assertTrue(system.get("statsOutboundDownlink").asBoolean)

        // dns + routing
        assertEquals("8.8.8.8", root.getAsJsonObject("dns").getAsJsonArray("servers")[0].asString)
        val rules = root.getAsJsonObject("routing").getAsJsonArray("rules")
        assertTrue(rules.any { it.asJsonObject.get("port")?.asString == "53" })
        val directRule = rules.first { it.asJsonObject.get("outboundTag")?.asString == "direct" }.asJsonObject
        assertTrue(directRule.getAsJsonArray("ip").map { it.asString }.contains("geoip:ir"))
        val last = rules[rules.size() - 1].asJsonObject
        assertEquals("proxy", last.get("outboundTag").asString)
    }

    @Test
    fun globalModeHasNoBypassRules() {
        val json = ConfigBuilder.build(vlessProfile(), ConfigBuilder.Options(routeMode = "global"))
        val rules = JsonParser.parseString(json).asJsonObject.getAsJsonObject("routing").getAsJsonArray("rules")
        assertNull(rules.firstOrNull { it.asJsonObject.get("outboundTag")?.asString == "direct" })
        assertEquals("AsIs", JsonParser.parseString(json).asJsonObject.getAsJsonObject("routing").get("domainStrategy").asString)
    }

    @Test
    fun fakeDnsAddsPoolAndServer() {
        val json = ConfigBuilder.build(
            vlessProfile(),
            ConfigBuilder.Options(enableFakeDns = true, enableLocalProxy = false, allowLan = true, preferIpv6 = true)
        )
        val root = JsonParser.parseString(json).asJsonObject
        assertTrue(root.has("fakedns"))
        assertEquals("fakedns", root.getAsJsonObject("dns").getAsJsonArray("servers")[0].asString)
        assertEquals("UseIPv6", root.getAsJsonObject("dns").get("queryStrategy").asString)
        val inbounds = root.getAsJsonArray("inbounds")
        assertEquals(1, inbounds.size())
        assertEquals("tun", inbounds[0].asJsonObject.get("protocol").asString)
    }

    @Test
    fun buildsVmessOutbound() {
        val p = Profile(
            name = "vmess", protocol = ProtocolType.VMESS, host = "1.2.3.4", port = 80,
            uuid = "id-1", alterId = 0, method = "auto", network = "tcp", security = "none"
        )
        val ob = ConfigBuilder.outbound(p)
        assertEquals("vmess", ob.get("protocol").asString)
        val settings = ob.getAsJsonObject("settings")
        assertFalse(settings.has("vnext"))
        assertEquals("1.2.3.4", settings.get("address").asString)
        assertEquals(80, settings.get("port").asInt)
        assertEquals("id-1", settings.get("id").asString)
        assertEquals("auto", settings.get("security").asString)
        // `alterId` is not part of the Xray-core v26 VMess outbound schema anymore.
        assertFalse(settings.has("alterId"))
        assertEquals("none", ob.getAsJsonObject("streamSettings").get("security").asString)
    }

    @Test
    fun buildsTrojanOutboundWithDefaultTls() {
        val p = Parser.parseUri("trojan://pw@t.example.com:443?sni=t.example.com#t")!!
        val ob = ConfigBuilder.outbound(p)
        assertEquals("trojan", ob.get("protocol").asString)
        val settings = ob.getAsJsonObject("settings")
        assertFalse(settings.has("servers"))
        assertEquals("t.example.com", settings.get("address").asString)
        assertEquals(443, settings.get("port").asInt)
        assertEquals("pw", settings.get("password").asString)
        assertEquals("tls", ob.getAsJsonObject("streamSettings").get("security").asString)
        assertEquals("t.example.com", ob.getAsJsonObject("streamSettings").getAsJsonObject("tlsSettings").get("serverName").asString)
    }

    @Test
    fun buildsShadowsocksOutbound() {
        val p = Profile(
            name = "ss", protocol = ProtocolType.SHADOWSOCKS, host = "5.6.7.8", port = 8388,
            method = "aes-256-gcm", password = "pw"
        )
        val ob = ConfigBuilder.outbound(p)
        assertEquals("shadowsocks", ob.get("protocol").asString)
        val settings = ob.getAsJsonObject("settings")
        assertFalse(settings.has("servers"))
        assertEquals("5.6.7.8", settings.get("address").asString)
        assertEquals(8388, settings.get("port").asInt)
        assertEquals("aes-256-gcm", settings.get("method").asString)
        assertEquals("pw", settings.get("password").asString)
    }

    // ───────────────────────── v1.0.6 flat outbound schema (Xray-core v26.12.22) ─────────────────────────

    @Test
    fun buildsSocksOutboundWithFlatSettings() {
        val p = Parser.parseUri("socks://dXNlcjpwYXNz@proxy.example.com:1080#s")!!
        assertEquals(ProtocolType.SOCKS, p.protocol)
        val ob = ConfigBuilder.outbound(p)
        assertEquals("socks", ob.get("protocol").asString)
        val settings = ob.getAsJsonObject("settings")
        assertFalse(settings.has("servers"))
        assertEquals("proxy.example.com", settings.get("address").asString)
        assertEquals(1080, settings.get("port").asInt)
        assertEquals("user", settings.get("user").asString)
        assertEquals("pass", settings.get("pass").asString)
    }

    @Test
    fun buildsHttpOutboundWithFlatSettings() {
        // Same shape as the config from Reza's screenshot: host pan.hospitaldt.ir:16451 with user/pass.
        val p = Parser.parseUri("http://alice:s3cret@pan.hospitaldt.ir:16451#http")!!
        assertEquals(ProtocolType.HTTP, p.protocol)
        val ob = ConfigBuilder.outbound(p)
        assertEquals("http", ob.get("protocol").asString)
        val settings = ob.getAsJsonObject("settings")
        assertFalse(settings.has("servers"))
        assertEquals("pan.hospitaldt.ir", settings.get("address").asString)
        assertEquals(16451, settings.get("port").asInt)
        assertEquals("alice", settings.get("user").asString)
        assertEquals("s3cret", settings.get("pass").asString)
        assertNull(ob.get("streamSettings"))
    }

    @Test
    fun anonymousHttpOutboundOmitsCredentials() {
        val p = Profile(name = "http", protocol = ProtocolType.HTTP, host = "1.2.3.4", port = 8080, network = "tcp", security = "none")
        val settings = ConfigBuilder.outbound(p).getAsJsonObject("settings")
        assertEquals("1.2.3.4", settings.get("address").asString)
        assertEquals(8080, settings.get("port").asInt)
        assertFalse(settings.has("user"))
        assertFalse(settings.has("pass"))
        assertFalse(settings.has("servers"))
    }

    @Test
    fun allProxyOutboundsUseFlatSettingsOnly() {
        val profiles = listOf(
            vlessProfile(),
            Profile(name = "vmess", protocol = ProtocolType.VMESS, host = "v.example.com", port = 443, uuid = "11111111-2222-3333-4444-555555555555"),
            Parser.parseUri("trojan://pw@t.example.com:443#t")!!,
            Profile(name = "ss", protocol = ProtocolType.SHADOWSOCKS, host = "s.example.com", port = 8388, method = "aes-256-gcm", password = "pw"),
            Parser.parseUri("socks://dXNlcjpwYXNz@s.example.com:1080#s")!!,
            Parser.parseUri("http://alice:s3cret@p.example.com:8080#h")!!
        )
        for (p in profiles) {
            val settings = ConfigBuilder.outbound(p).getAsJsonObject("settings")
            assertFalse("${p.protocol}: vnext still emitted", settings.has("vnext"))
            assertFalse("${p.protocol}: servers still emitted", settings.has("servers"))
            assertNotNull("${p.protocol}: address missing", settings.get("address"))
            assertNotNull("${p.protocol}: port missing", settings.get("port"))
        }
    }

    @Test
    fun rawJsonLegacyNestedOutboundsAreMigrated() {
        val raw = """{"outbounds":[
            {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"v.example.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"tls"}},
            {"tag":"t2","protocol":"trojan","settings":{"servers":[{"address":"t.example.com","port":443,"password":"tpw"}]}},
            {"tag":"t3","protocol":"shadowsocks","settings":{"servers":[{"address":"s.example.com","port":8388,"method":"aes-256-gcm","password":"spw"}]}},
            {"tag":"t4","protocol":"socks","settings":{"servers":[{"address":"k.example.com","port":1080,"users":[{"user":"u1","pass":"p1"}]}]}},
            {"tag":"t5","protocol":"http","settings":{"servers":[{"address":"h.example.com","port":8080,"users":[{"user":"u2","pass":"p2"}]}]}},
            {"tag":"t6","protocol":"vmess","settings":{"vnext":[{"address":"m.example.com","port":443,"users":[{"id":"22222222-2222-3333-4444-555555555555","security":"auto","alterId":0}]}]}},
            {"tag":"direct","protocol":"freedom","settings":{}}
        ]}"""
        val p = Profile(name = "raw", protocol = ProtocolType.JSON, rawJson = raw)
        val root = JsonParser.parseString(ConfigBuilder.build(p, ConfigBuilder.Options())).asJsonObject
        val obs = root.getAsJsonArray("outbounds")
        for (el in obs) {
            val settings = el.asJsonObject.getAsJsonObject("settings")
            assertFalse(settings.has("vnext"))
            if (el.asJsonObject.get("protocol").asString != "freedom") assertFalse(settings.has("servers"))
        }
        val vless = obs.first { it.asJsonObject.get("tag").asString == "proxy" }.asJsonObject
        assertEquals("v.example.com", vless.getAsJsonObject("settings").get("address").asString)
        assertEquals(443, vless.getAsJsonObject("settings").get("port").asInt)
        assertEquals("11111111-2222-3333-4444-555555555555", vless.getAsJsonObject("settings").get("id").asString)
        assertEquals("none", vless.getAsJsonObject("settings").get("encryption").asString)
        assertEquals("xtls-rprx-vision", vless.getAsJsonObject("settings").get("flow").asString)
        assertEquals("tls", vless.getAsJsonObject("streamSettings").get("security").asString)
        val trojan = obs.first { it.asJsonObject.get("tag").asString == "t2" }.asJsonObject.getAsJsonObject("settings")
        assertEquals("tpw", trojan.get("password").asString)
        val ss = obs.first { it.asJsonObject.get("tag").asString == "t3" }.asJsonObject.getAsJsonObject("settings")
        assertEquals("aes-256-gcm", ss.get("method").asString)
        assertEquals("spw", ss.get("password").asString)
        val socks = obs.first { it.asJsonObject.get("tag").asString == "t4" }.asJsonObject.getAsJsonObject("settings")
        assertEquals("u1", socks.get("user").asString)
        assertEquals("p1", socks.get("pass").asString)
        val http = obs.first { it.asJsonObject.get("tag").asString == "t5" }.asJsonObject.getAsJsonObject("settings")
        assertEquals("h.example.com", http.get("address").asString)
        assertEquals("u2", http.get("user").asString)
        assertEquals("p2", http.get("pass").asString)
        val vmess = obs.first { it.asJsonObject.get("tag").asString == "t6" }.asJsonObject.getAsJsonObject("settings")
        assertEquals("m.example.com", vmess.get("address").asString)
        assertEquals("22222222-2222-3333-4444-555555555555", vmess.get("id").asString)
        assertEquals("auto", vmess.get("security").asString)
    }

    @Test
    fun measureConfigMigratesLegacyJsonOutbounds() {
        val raw = """{"outbounds":[{"tag":"proxy","protocol":"http","settings":{"servers":[{"address":"pan.hospitaldt.ir","port":16451,"users":[{"user":"u","pass":"p"}]}]}}]}"""
        val p = Profile(name = "raw", protocol = ProtocolType.JSON, rawJson = raw)
        val root = JsonParser.parseString(ConfigBuilder.buildForMeasure(p)).asJsonObject
        val settings = root.getAsJsonArray("outbounds")[0].asJsonObject.getAsJsonObject("settings")
        assertFalse(settings.has("servers"))
        assertEquals("pan.hospitaldt.ir", settings.get("address").asString)
        assertEquals(16451, settings.get("port").asInt)
        assertEquals("u", settings.get("user").asString)
        assertEquals("p", settings.get("pass").asString)
    }

    @Test
    fun jsonProfileOutboundMigratesLegacyServers() {
        val raw = """{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"k.example.com","port":1080,"users":[{"user":"u","pass":"p"}]}]}}]}"""
        val p = Profile(name = "raw", protocol = ProtocolType.JSON, rawJson = raw)
        val ob = ConfigBuilder.outbound(p)
        assertEquals("proxy", ob.get("tag").asString)
        val settings = ob.getAsJsonObject("settings")
        assertFalse(settings.has("servers"))
        assertEquals("k.example.com", settings.get("address").asString)
        assertEquals("u", settings.get("user").asString)
    }

    @Test
    fun buildsWireGuardOutboundFromConf() {
        val conf = """
            [Interface]
            PrivateKey = priv=
            Address = 172.16.0.2/32
            DNS = 1.1.1.1
            MTU = 1280
            [Peer]
            PublicKey = pub=
            PresharedKey = psk=
            Endpoint = wg.example.com:51820
            Reserved = 10,20,30
            PersistentKeepalive = 25
        """.trimIndent()
        val p = Parser.parseWireGuardConf(conf, "wg")!!
        val ob = ConfigBuilder.outbound(p)
        assertEquals("wireguard", ob.get("protocol").asString)
        val settings = ob.getAsJsonObject("settings")
        assertEquals("priv=", settings.get("secretKey").asString)
        assertEquals("172.16.0.2/32", settings.getAsJsonArray("address")[0].asString)
        assertEquals(1280, settings.get("mtu").asInt)
        assertTrue(settings.get("noKernelTun").asBoolean)
        // Xray-core v26 decodes WireGuardConfig.Reserved ([]byte) from a base64 string of 3 bytes.
        assertEquals("ChQe", settings.get("reserved").asString)
        assertEquals("1.1.1.1", settings.getAsJsonArray("remoteDNS")[0].asString)
        val peer = settings.getAsJsonArray("peers")[0].asJsonObject
        assertEquals("pub=", peer.get("publicKey").asString)
        assertEquals("psk=", peer.get("preSharedKey").asString)
        assertEquals("wg.example.com:51820", peer.get("endpoint").asString)
        assertEquals(25, peer.get("keepAlive").asInt)
    }

    @Test
    fun buildsMeasureConfigWithoutInbounds() {
        val json = ConfigBuilder.buildForMeasure(vlessProfile())
        val root = JsonParser.parseString(json).asJsonObject
        assertEquals(0, root.getAsJsonArray("inbounds").size())
        assertEquals("vless", root.getAsJsonArray("outbounds")[0].asJsonObject.get("protocol").asString)
        assertFalse(root.has("stats"))
    }

    @Test
    fun buildFromRawJsonInjectsTunAndStats() {
        val raw = """{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.com","port":443,"users":[{"id":"u"}]}]}},{"protocol":"freedom","tag":"direct"}]}"""
        val p = Profile(name = "raw", protocol = ProtocolType.JSON, rawJson = raw)
        val json = ConfigBuilder.build(p, ConfigBuilder.Options())
        val root = JsonParser.parseString(json).asJsonObject
        val inbounds = root.getAsJsonArray("inbounds")
        assertTrue(inbounds.any { it.asJsonObject.get("protocol").asString == "tun" })
        assertTrue(inbounds.any { it.asJsonObject.get("protocol").asString == "socks" })
        assertEquals("proxy", root.getAsJsonArray("outbounds")[0].asJsonObject.get("tag").asString)
        assertTrue(root.has("stats"))
        assertNotNull(root.get("routing"))
    }

    @Test
    fun customRulesAreAppendedToRouting() {
        val rules = listOf("domain:example.com -> direct", "ip:1.2.3.4/32 -> proxy", "keyword:ads -> block", "{bad json")
        val json = ConfigBuilder.build(vlessProfile(), ConfigBuilder.Options(customRules = rules, routeMode = "global"))
        val arr = JsonParser.parseString(json).asJsonObject.getAsJsonObject("routing").getAsJsonArray("rules")
        val domainRule = arr.first { it.asJsonObject.get("domain")?.asJsonArray?.get(0)?.asString == "full:example.com" }.asJsonObject
        assertEquals("direct", domainRule.get("outboundTag").asString)
        val ipRule = arr.first { it.asJsonObject.get("ip")?.asJsonArray?.get(0)?.asString == "1.2.3.4/32" }.asJsonObject
        assertEquals("proxy", ipRule.get("outboundTag").asString)
        val kwRule = arr.first { it.asJsonObject.get("domain")?.asJsonArray?.get(0)?.asString == "keyword:ads" }.asJsonObject
        assertEquals("block", kwRule.get("outboundTag").asString)
    }

    // ───────────────────────── v1.0.5 missing-geodata fallback ─────────────────────────

    @Test
    fun missingGeoipStripsGeoRulesAndUsesLiteralPrivateCidrs() {
        val json = ConfigBuilder.build(
            vlessProfile(),
            ConfigBuilder.Options(hasGeoip = false, hasGeosite = false)
        )
        val routing = JsonParser.parseString(json).asJsonObject.getAsJsonObject("routing")
        val routingStr = routing.toString()
        assertFalse(routingStr.contains("geoip:"))
        assertFalse(routingStr.contains("geosite:"))
        val rules = routing.getAsJsonArray("rules")
        val directRule = rules.first { it.asJsonObject.get("outboundTag")?.asString == "direct" }.asJsonObject
        val ips = directRule.getAsJsonArray("ip").map { it.asString }
        assertTrue(ips.contains("10.0.0.0/8"))
        assertTrue(ips.contains("192.168.0.0/16"))
        // proxy catch-all still last
        assertEquals("proxy", rules[rules.size() - 1].asJsonObject.get("outboundTag").asString)
    }

    @Test
    fun missingGeodataStillStartsWithGeoipPresent() {
        val json = ConfigBuilder.build(vlessProfile(), ConfigBuilder.Options())
        val routing = JsonParser.parseString(json).asJsonObject.getAsJsonObject("routing")
        val directRule = routing.getAsJsonArray("rules")
            .first { it.asJsonObject.get("outboundTag")?.asString == "direct" }.asJsonObject
        val ips = directRule.getAsJsonArray("ip").map { it.asString }
        assertTrue(ips.contains("geoip:ir"))
        assertTrue(ips.contains("geoip:private"))
    }

    @Test
    fun customGeoRulesAreFilteredWhenGeodataMissing() {
        val rules = listOf(
            "ip:geoip:ir -> direct",
            "{\"type\":\"field\",\"domain\":[\"geosite:category-ads-all\"],\"outboundTag\":\"block\"}",
            "domain:example.com -> direct",
            "{\"type\":\"field\",\"ip\":[\"geoip:cn\"],\"outboundTag\":\"direct\"}"
        )
        val json = ConfigBuilder.build(
            vlessProfile(),
            ConfigBuilder.Options(customRules = rules, routeMode = "bypass_lan", hasGeoip = false, hasGeosite = false)
        )
        val routingStr = JsonParser.parseString(json).asJsonObject.getAsJsonObject("routing").toString()
        assertFalse(routingStr.contains("geoip:"))
        assertFalse(routingStr.contains("geosite:"))
        val arr = JsonParser.parseString(json).asJsonObject.getAsJsonObject("routing").getAsJsonArray("rules")
        assertTrue(arr.any { it.asJsonObject.get("domain")?.asJsonArray?.get(0)?.asString == "full:example.com" })
        val bypass = arr.first {
            it.asJsonObject.get("outboundTag")?.asString == "direct" && it.asJsonObject.has("ip")
        }.asJsonObject
        assertTrue(bypass.getAsJsonArray("ip").map { it.asString }.contains("10.0.0.0/8"))
    }

    @Test
    fun rawJsonGeoRulesAreStrippedWhenGeodataMissing() {
        val raw = """{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.com","port":443,"users":[{"id":"u"}]}]}},{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[{"type":"field","ip":["geoip:ir"],"outboundTag":"direct"},{"type":"field","domain":["geosite:cn"],"outboundTag":"direct"},{"type":"field","domain":["full:a.com"],"outboundTag":"direct"}]}}"""
        val p = Profile(name = "raw", protocol = ProtocolType.JSON, rawJson = raw)
        val json = ConfigBuilder.build(p, ConfigBuilder.Options(hasGeoip = false, hasGeosite = false))
        val routingStr = JsonParser.parseString(json).asJsonObject.getAsJsonObject("routing").toString()
        assertFalse(routingStr.contains("geoip:"))
        assertFalse(routingStr.contains("geosite:"))
        assertTrue(routingStr.contains("full:a.com"))
    }

    @Test
    fun tcpHttpHeaderObfuscationIsEmitted() {
        val p = Parser.parseUri("vless://uuid@a.com:8080?security=none&type=tcp&headerType=http&host=cdn.com&path=%2Fh#tcp-http")!!
        assertEquals("http", p.headerType)
        val stream = ConfigBuilder.streamSettings(p)
        assertEquals("tcp", stream.get("network").asString)
        val header = stream.getAsJsonObject("tcpSettings").getAsJsonObject("header")
        assertEquals("http", header.get("type").asString)
        val request = header.getAsJsonObject("request")
        assertEquals("/h", request.getAsJsonArray("path")[0].asString)
        assertEquals("cdn.com", request.getAsJsonObject("headers").getAsJsonArray("Host")[0].asString)
    }

    // ───────────────────────── v1.0.8 TLS removed-field fixes (Xray-core v26.12.22) ─────────────────────────

    @Test
    fun allowInsecureIsNeverEmittedForAnyProfile() {
        val profiles = listOf(
            vlessProfile().copy(allowInsecure = true),
            Profile(
                name = "vmess-tls", protocol = ProtocolType.VMESS, host = "v.example.com", port = 443,
                uuid = "11111111-2222-3333-4444-555555555555", network = "ws", security = "tls",
                allowInsecure = true
            ),
            Parser.parseUri("trojan://pw@t.example.com:443?allowInsecure=1#t")!!,
            Profile(
                name = "ss-tls", protocol = ProtocolType.SHADOWSOCKS, host = "s.example.com", port = 8388,
                method = "aes-256-gcm", password = "pw", network = "tcp", security = "tls", allowInsecure = true
            ),
            Profile(
                name = "http-tls", protocol = ProtocolType.HTTP, host = "h.example.com", port = 8443,
                network = "tcp", security = "tls", allowInsecure = true
            )
        )
        for (p in profiles) {
            val stream = ConfigBuilder.outbound(p).getAsJsonObject("streamSettings")
            assertNotNull("${p.protocol}: streamSettings missing", stream)
            val tls = stream.getAsJsonObject("tlsSettings")
            assertNotNull("${p.protocol}: tlsSettings missing", tls)
            assertFalse("${p.protocol}: allowInsecure still emitted", tls.has("allowInsecure"))
            assertFalse("${p.protocol}: allowInsecure in full config", ConfigBuilder.build(p, ConfigBuilder.Options()).contains("allowInsecure"))
            assertFalse("${p.protocol}: allowInsecure in measure config", ConfigBuilder.buildForMeasure(p).contains("allowInsecure"))
        }
    }

    @Test
    fun rawJsonAllowInsecureIsStrippedEverywhere() {
        val raw = """{
            "inbounds":[{"tag":"socks-in","port":10808,"protocol":"socks","settings":{"auth":"noauth"},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true}}}],
            "outbounds":[
                {"tag":"proxy","protocol":"vless","settings":{"address":"v.example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","encryption":"none"},
                 "streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"v.example.com","allowInsecure":true,"pinnedPeerCertSha256":"01"},"xhttpSettings":{"path":"/x","mode":"stream-one","downloadSettings":{"network":"xhttp","security":"tls","tlsSettings":{"allowInsecure":true}}}}},
                {"tag":"legacy","protocol":"trojan","settings":{"servers":[{"address":"t.example.com","port":443,"password":"pw"}]},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}},
                {"tag":"direct","protocol":"freedom","settings":{}}
            ]
        }"""
        val p = Profile(name = "raw", protocol = ProtocolType.JSON, rawJson = raw)
        val json = ConfigBuilder.build(p, ConfigBuilder.Options())
        assertFalse(json.contains("allowInsecure"))
        assertTrue(json.contains("pinnedPeerCertSha256")) // only allowInsecure is dropped
        val root = JsonParser.parseString(json).asJsonObject
        val legacy = root.getAsJsonArray("outbounds").first { it.asJsonObject.get("tag").asString == "legacy" }.asJsonObject
        assertFalse(legacy.getAsJsonObject("settings").has("servers"))
        assertEquals("t.example.com", legacy.getAsJsonObject("settings").get("address").asString)
        assertFalse(ConfigBuilder.buildForMeasure(p).contains("allowInsecure"))
        assertFalse(ConfigBuilder.outbound(p).toString().contains("allowInsecure"))
    }

    @Test
    fun rawJsonMigrationHelpersStripAllowInsecure() {
        val root = JsonParser.parseString(
            """{"outbounds":[
                {"tag":"a","protocol":"vless","settings":{"address":"a.com","port":443,"id":"u","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}},
                {"tag":"b","protocol":"trojan","settings":{"servers":[{"address":"b.com","port":443,"password":"pw"}]},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}
            ]}"""
        ).asJsonObject
        assertEquals(1, ConfigBuilder.migrateRawOutbounds(root))
        assertEquals(0, ConfigBuilder.stripRemovedTlsFields(root))
        assertFalse(root.toString().contains("allowInsecure"))

        val single = JsonParser.parseString(
            """{"tag":"p","protocol":"vless","settings":{"address":"a.com","port":443,"id":"u","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}"""
        ).asJsonObject
        assertFalse(ConfigBuilder.migrateLegacyOutbound(single))
        assertFalse(single.toString().contains("allowInsecure"))
        assertEquals("tls", single.getAsJsonObject("streamSettings").get("security").asString)
    }

    @Test
    fun pcsAndVcnAreParsedAndEmittedWhenValid() {
        val hash = "54807151BD83523FEE9081F08D708AECB59A3F3E75F154D7E96D35F51149FF8E"
        val p = Parser.parseUri("vless://u@a.com:443?security=tls&sni=a.com&pcs=${hash.take(2)}:${hash.drop(2)}&vcn=a.com,www.a.com#p")!!
        assertEquals(hash, p.pinnedPeerCertSha256?.replace(":", "")?.uppercase())
        assertEquals("a.com,www.a.com", p.verifyPeerCertByName)
        val tls = ConfigBuilder.outbound(p).getAsJsonObject("streamSettings").getAsJsonObject("tlsSettings")
        assertEquals(hash.lowercase(), tls.get("pinnedPeerCertSha256").asString)
        assertEquals("a.com,www.a.com", tls.get("verifyPeerCertByName").asString)
        assertFalse(tls.has("allowInsecure"))
    }

    @Test
    fun invalidPcsAndVcnAreOmitted() {
        val bad = Profile(
            name = "bad pin", protocol = ProtocolType.VLESS, host = "a.com", port = 443,
            uuid = "11111111-2222-3333-4444-555555555555", network = "tcp", security = "tls",
            pinnedPeerCertSha256 = "not-hex, abcd, " + "zz".repeat(32),
            verifyPeerCertByName = "bad name, evil/name"
        )
        val tls = ConfigBuilder.streamSettings(bad).getAsJsonObject("tlsSettings")
        assertFalse(tls.has("pinnedPeerCertSha256"))
        assertFalse(tls.has("verifyPeerCertByName"))

        // Valid entries among invalid ones survive, normalized.
        val mixed = bad.copy(
            pinnedPeerCertSha256 = "nope, 54:80:" + "71".repeat(30),
            verifyPeerCertByName = "Good.example.com, bad name"
        )
        val tls2 = ConfigBuilder.streamSettings(mixed).getAsJsonObject("tlsSettings")
        assertEquals(("5480" + "71".repeat(30)).lowercase(), tls2.get("pinnedPeerCertSha256").asString)
        assertEquals("Good.example.com", tls2.get("verifyPeerCertByName").asString)
    }

    @Test
    fun removedLegacyTransportsAreMappedToXhttp() {
        val h2 = Profile(
            name = "h2", protocol = ProtocolType.VMESS, host = "v.example.com", port = 443,
            uuid = "11111111-2222-3333-4444-555555555555", network = "h2", security = "tls",
            hostHeader = "cdn.example.com", path = "/h2"
        )
        val s1 = ConfigBuilder.streamSettings(h2)
        assertEquals("xhttp", s1.get("network").asString)
        assertFalse(s1.has("httpSettings"))
        val x1 = s1.getAsJsonObject("xhttpSettings")
        assertEquals("/h2", x1.get("path").asString)
        assertEquals("cdn.example.com", x1.get("host").asString)
        assertEquals("stream-one", x1.get("mode").asString)

        val quic = h2.copy(name = "quic", network = "quic", path = "/q")
        val s2 = ConfigBuilder.streamSettings(quic)
        assertEquals("xhttp", s2.get("network").asString)
        assertEquals("stream-one", s2.getAsJsonObject("xhttpSettings").get("mode").asString)
        assertEquals("h3", s2.getAsJsonObject("tlsSettings").getAsJsonArray("alpn")[0].asString)

        // XHTTP modes are validated against the Xray enum; unknown values are not emitted.
        val bogus = h2.copy(network = "xhttp", mode = "bogus")
        assertFalse(ConfigBuilder.streamSettings(bogus).getAsJsonObject("xhttpSettings").has("mode"))
        val valid = h2.copy(network = "xhttp", mode = "packet-up")
        assertEquals("packet-up", ConfigBuilder.streamSettings(valid).getAsJsonObject("xhttpSettings").get("mode").asString)
    }
}
