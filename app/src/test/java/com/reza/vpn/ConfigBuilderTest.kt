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
        assertEquals(1500, tun.getAsJsonObject("settings").get("MTU").asInt)
        assertEquals("tun", tun.get("tag").asString)
        assertTrue(tun.getAsJsonObject("sniffing").get("enabled").asBoolean)

        // proxy outbound
        val outbounds = root.getAsJsonArray("outbounds")
        val tags = outbounds.map { it.asJsonObject.get("tag").asString }
        assertEquals(listOf("proxy", "direct", "block", "dns-out"), tags)
        val proxy = outbounds[0].asJsonObject
        assertEquals("vless", proxy.get("protocol").asString)
        val vnext = proxy.getAsJsonObject("settings").getAsJsonArray("vnext")[0].asJsonObject
        assertEquals("example.com", vnext.get("address").asString)
        assertEquals(443, vnext.get("port").asInt)
        val user = vnext.getAsJsonArray("users")[0].asJsonObject
        assertEquals("11111111-2222-3333-4444-555555555555", user.get("id").asString)
        assertEquals("none", user.get("encryption").asString)
        assertEquals("xtls-rprx-vision", user.get("flow").asString)

        val stream = proxy.getAsJsonObject("streamSettings")
        assertEquals("ws", stream.get("network").asString)
        assertEquals("tls", stream.get("security").asString)
        val ws = stream.getAsJsonObject("wsSettings")
        assertEquals("/ws", ws.get("path").asString)
        assertEquals("cdn.example.com", ws.getAsJsonObject("headers").get("Host").asString)
        val tls = stream.getAsJsonObject("tlsSettings")
        assertEquals("cdn.example.com", tls.get("serverName").asString)
        assertEquals("chrome", tls.get("fingerprint").asString)
        assertFalse(tls.get("allowInsecure").asBoolean)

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
        val user = ob.getAsJsonObject("settings").getAsJsonArray("vnext")[0].asJsonObject
            .getAsJsonArray("users")[0].asJsonObject
        assertEquals("id-1", user.get("id").asString)
        assertEquals(0, user.get("alterId").asInt)
        assertEquals("auto", user.get("security").asString)
        assertEquals("none", ob.getAsJsonObject("streamSettings").get("security").asString)
    }

    @Test
    fun buildsTrojanOutboundWithDefaultTls() {
        val p = Parser.parseUri("trojan://pw@t.example.com:443?sni=t.example.com#t")!!
        val ob = ConfigBuilder.outbound(p)
        assertEquals("trojan", ob.get("protocol").asString)
        val server = ob.getAsJsonObject("settings").getAsJsonArray("servers")[0].asJsonObject
        assertEquals("pw", server.get("password").asString)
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
        val server = ob.getAsJsonObject("settings").getAsJsonArray("servers")[0].asJsonObject
        assertEquals("aes-256-gcm", server.get("method").asString)
        assertEquals("pw", server.get("password").asString)
    }

    @Test
    fun buildsWireGuardOutboundFromConf() {
        val conf = """
            [Interface]
            PrivateKey = priv=
            Address = 172.16.0.2/32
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
        val reserved = settings.getAsJsonArray("reserved").map { it.asInt }
        assertEquals(listOf(10, 20, 30), reserved)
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
        val stream = ConfigBuilder.streamSettings(p, false)
        assertEquals("tcp", stream.get("network").asString)
        val header = stream.getAsJsonObject("tcpSettings").getAsJsonObject("header")
        assertEquals("http", header.get("type").asString)
        val request = header.getAsJsonObject("request")
        assertEquals("/h", request.getAsJsonArray("path")[0].asString)
        assertEquals("cdn.com", request.getAsJsonObject("headers").getAsJsonArray("Host")[0].asString)
    }
}
