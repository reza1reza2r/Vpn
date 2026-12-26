package com.reza.vpn

import com.reza.vpn.data.Parser
import com.reza.vpn.data.ProtocolType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class ParserTest {

    private fun b64(s: String): String = Base64.getEncoder().encodeToString(s.toByteArray(Charsets.UTF_8))

    @Test
    fun parsesVlessWsTlsUri() {
        val uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=%2Fws%3Fed%3D2048&fp=chrome&alpn=h2%2Chttp%2F1.1&allowInsecure=1#My%20VLESS"
        val p = Parser.parseUri(uri)
        assertNotNull(p)
        p!!
        assertEquals(ProtocolType.VLESS, p.protocol)
        assertEquals("11111111-2222-3333-4444-555555555555", p.uuid)
        assertEquals("example.com", p.host)
        assertEquals(443, p.port)
        assertEquals("tls", p.security)
        assertEquals("ws", p.network)
        assertEquals("cdn.example.com", p.sni)
        assertEquals("cdn.example.com", p.hostHeader)
        assertEquals("/ws?ed=2048", p.path)
        assertEquals("chrome", p.fingerprint)
        assertEquals("h2,http/1.1", p.alpn)
        assertTrue(p.allowInsecure)
        assertEquals("My VLESS", p.name)
        assertEquals("none", p.method)
    }

    @Test
    fun parsesVlessRealityWithIpv6Host() {
        val uri = "vless://aaaa-bbbb-cccc@[2001:db8::1]:8443?security=reality&sni=www.microsoft.com&pbk=PUBKEY123&sid=ab12&fp=chrome&flow=xtls-rprx-vision&type=tcp#Reality"
        val p = Parser.parseUri(uri)!!
        assertEquals("2001:db8::1", p.host)
        assertEquals(8443, p.port)
        assertEquals("reality", p.security)
        assertEquals("PUBKEY123", p.publicKey)
        assertEquals("ab12", p.shortId)
        assertEquals("xtls-rprx-vision", p.flow)
        assertEquals("www.microsoft.com", p.sni)
    }

    @Test
    fun parsesVmessBase64Json() {
        val json = """{"v":"2","ps":"vmess-test","add":"1.2.3.4","port":"8080","id":"uuid-vmess","aid":"0","scy":"auto","net":"ws","type":"none","host":"ws.example.com","path":"/path","tls":"tls","sni":"sni.example.com","alpn":"h2"}"""
        val p = Parser.parseUri("vmess://" + b64(json))
        assertNotNull(p)
        p!!
        assertEquals(ProtocolType.VMESS, p.protocol)
        assertEquals("vmess-test", p.name)
        assertEquals("1.2.3.4", p.host)
        assertEquals(8080, p.port)
        assertEquals("uuid-vmess", p.uuid)
        assertEquals("ws", p.network)
        assertEquals("tls", p.security)
        assertEquals("sni.example.com", p.sni)
        assertEquals("/path", p.path)
        assertEquals("ws.example.com", p.hostHeader)
    }

    @Test
    fun parsesTrojanUri() {
        val uri = "trojan://secret-pass@trojan.example.com:443?security=tls&sni=trojan.example.com&type=grpc&serviceName=grpcsvc&fp=firefox#Trojan%20GRPC"
        val p = Parser.parseUri(uri)!!
        assertEquals(ProtocolType.TROJAN, p.protocol)
        assertEquals("secret-pass", p.password)
        assertEquals("trojan.example.com", p.host)
        assertEquals(443, p.port)
        assertEquals("tls", p.security)
        assertEquals("grpc", p.network)
        assertEquals("grpcsvc", p.serviceName)
        assertEquals("Trojan GRPC", p.name)
    }

    @Test
    fun parsesTrojanDefaultTls() {
        val p = Parser.parseUri("trojan://pw@example.org:8443#plain")!!
        assertEquals("tls", p.security)
        assertEquals("tcp", p.network)
    }

    @Test
    fun parsesShadowsocksSip002() {
        val cred = b64("aes-256-gcm:my-password")
        val uri = "ss://$cred@ss.example.com:8388?plugin=obfs-local#SS%20Node"
        val p = Parser.parseUri(uri)!!
        assertEquals(ProtocolType.SHADOWSOCKS, p.protocol)
        assertEquals("aes-256-gcm", p.method)
        assertEquals("my-password", p.password)
        assertEquals("ss.example.com", p.host)
        assertEquals(8388, p.port)
        assertEquals("SS Node", p.name)
    }

    @Test
    fun parsesShadowsocksLegacyBase64() {
        val uri = "ss://" + b64("chacha20-ietf-poly1305:pw123@1.1.1.1:443") + "#legacy"
        val p = Parser.parseUri(uri)!!
        assertEquals(ProtocolType.SHADOWSOCKS, p.protocol)
        assertEquals("chacha20-ietf-poly1305", p.method)
        assertEquals("pw123", p.password)
        assertEquals("1.1.1.1", p.host)
        assertEquals(443, p.port)
    }

    @Test
    fun parsesSocksAndHttpProxies() {
        val socks = Parser.parseUri("socks://" + b64("user:pass") + "@10.0.0.5:1080#socks-node")!!
        assertEquals(ProtocolType.SOCKS, socks.protocol)
        assertEquals("user", socks.username)
        assertEquals("pass", socks.password)
        assertEquals(1080, socks.port)

        val http = Parser.parseUri("http://user:secret@proxy.example.com:3128#http-proxy")!!
        assertEquals(ProtocolType.HTTP, http.protocol)
        assertEquals("user", http.username)
        assertEquals("secret", http.password)
        assertEquals(3128, http.port)
        assertFalse(Parser.isSubscriptionUrl("http://user:secret@proxy.example.com:3128"))
        assertTrue(Parser.isSubscriptionUrl("https://sub.example.com/link?token=abc"))
        assertFalse(Parser.isSubscriptionUrl("https://sub.example.com:8443"))
    }

    @Test
    fun parsesWireGuardConf() {
        val conf = """
            [Interface]
            PrivateKey = abcPRIVATEkey=
            Address = 172.16.0.2/32, fd01:5ca1:ab1e:80fa:ab1e:80fa:ab1e:1/128
            DNS = 1.1.1.1, 1.0.0.1
            MTU = 1280

            [Peer]
            PublicKey = defPUBLICkey=
            PresharedKey = ghiPSK=
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = engage.cloudflareclient.com:2408
            PersistentKeepalive = 25
            Reserved = 1,2,3
        """.trimIndent()
        val p = Parser.parseWireGuardConf(conf, "WG CF")
        assertNotNull(p)
        p!!
        assertEquals(ProtocolType.WIREGUARD, p.protocol)
        assertEquals("WG CF", p.name)
        assertEquals("engage.cloudflareclient.com", p.host)
        assertEquals(2408, p.port)
        assertEquals("abcPRIVATEkey=", p.privateKey)
        assertEquals("defPUBLICkey=", p.peerPublicKey)
        assertEquals("ghiPSK=", p.presharedKey)
        assertEquals("172.16.0.2/32,fd01:5ca1:ab1e:80fa:ab1e:80fa:ab1e:1/128", p.localAddress)
        assertEquals("1.1.1.1,1.0.0.1", p.dns)
        assertEquals(1280, p.mtu)
        assertEquals(25, p.keepalive)
        assertEquals("1,2,3", p.reserved)
    }

    @Test
    fun parsesSubscriptionUserinfo() {
        val info = Parser.parseSubscriptionUserinfo("upload=123456; download=987654; total=12884901888; expire=1767139200")!!
        assertEquals(123456L, info.upload)
        assertEquals(987654L, info.download)
        assertEquals(12884901888L, info.total)
        assertEquals(1767139200L, info.expire)
        assertNull(Parser.parseSubscriptionUserinfo(""))
        assertNull(Parser.parseSubscriptionUserinfo("garbage"))
    }

    @Test
    fun parsesBase64SubscriptionBodyWithMultipleLinks() {
        val body = listOf(
            "vless://uuid1@a.example.com:443?security=tls&type=ws&path=%2Fa#Node%201",
            "trojan://pw@b.example.com:443#Node%202",
            "ss://" + b64("aes-128-gcm:pw") + "@c.example.com:8388#Node%203"
        ).joinToString("\n")
        val content = Base64.getEncoder().encodeToString(body.toByteArray())
        val list = Parser.parseContent(content, "sub-1")
        assertEquals(3, list.size)
        assertEquals(ProtocolType.VLESS, list[0].protocol)
        assertEquals(ProtocolType.TROJAN, list[1].protocol)
        assertEquals(ProtocolType.SHADOWSOCKS, list[2].protocol)
        assertTrue(list.all { it.subscriptionId == "sub-1" })
    }

    @Test
    fun parsesRawJsonConfig() {
        val raw = """{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"x.example.com","port":443,"users":[{"id":"u"}]}]}},{"protocol":"freedom"}]}"""
        val p = Parser.parseJsonConfig(raw)!!
        assertEquals(ProtocolType.VLESS, p.protocol)
        assertEquals("x.example.com", p.host)
        assertEquals(443, p.port)
        assertEquals(raw, p.rawJson)
    }

    // ───────────────────────── v1.0.5 subscription edge cases ─────────────────────────

    @Test
    fun parsesPlainSubscriptionWithBomAndCrlf() {
        val body = "\uFEFF" + listOf(
            "vless://uuid1@a.example.com:443?security=tls&type=ws#Node 1",
            "trojan://pw@b.example.com:443#Node 2"
        ).joinToString("\r\n") + "\r\n"
        val report = Parser.parseContentReport(body, "sub-bom")
        assertEquals(2, report.profiles.size)
        assertEquals(0, report.skipped.size)
        assertEquals("uuid1", report.profiles[0].uuid)
        assertEquals(ProtocolType.TROJAN, report.profiles[1].protocol)
    }

    @Test
    fun parsesUrlSafeBase64WithoutPaddingAndLineWraps() {
        val body = listOf(
            "vless://uuid1@a.example.com:443?security=tls&type=ws#Node%20A",
            "trojan://pw@b.example.com:443#Node%20B"
        ).joinToString("\n")
        val std = Base64.getEncoder().encodeToString(body.toByteArray(Charsets.UTF_8))
        val urlSafe = std.replace('+', '-').replace('/', '_').trimEnd('=')
        val wrapped = urlSafe.chunked(20).joinToString("\n")
        val report = Parser.parseContentReport(wrapped, "sub-urlsafe")
        assertEquals(2, report.profiles.size)
        assertEquals(0, report.skipped.size)
        assertTrue(report.profiles.all { it.subscriptionId == "sub-urlsafe" })
    }

    @Test
    fun parsesDoubleBase64Subscription() {
        val body = "vless://uuid1@a.example.com:443?security=tls#inner\ntrojan://pw@b.example.com:443#inner2"
        val once = Base64.getEncoder().encodeToString(body.toByteArray(Charsets.UTF_8))
        val twice = Base64.getEncoder().encodeToString(once.toByteArray(Charsets.UTF_8))
        val report = Parser.parseContentReport(twice)
        assertEquals(2, report.profiles.size)
    }

    @Test
    fun parsesBase64BodyWherePlusBecameSpace() {
        val body = "vless://u@a.com:443?security=tls&type=ws#>>>"
        val std = Base64.getEncoder().encodeToString(body.toByteArray(Charsets.UTF_8))
        assertTrue("test needs a '+' in base64", std.contains("+"))
        val corrupted = std.replace('+', ' ')
        val report = Parser.parseContentReport(corrupted)
        assertEquals(1, report.profiles.size)
        assertEquals("u", report.profiles[0].uuid)
    }

    @Test
    fun defaultsMissingPortTo443() {
        val vless = Parser.parseUri("vless://uuid1@example.com?security=tls&sni=example.com#no-port")
        assertNotNull(vless)
        assertEquals(443, vless!!.port)
        val trojan = Parser.parseUri("trojan://pw@example.org#no-port")
        assertNotNull(trojan)
        assertEquals(443, trojan!!.port)
    }

    @Test
    fun parsesVmessWithNumericFieldsAndPlainJsonPayload() {
        val json = """{"v":"2","ps":"numeric","add":"1.2.3.4","port":8443,"id":"uuid-1","aid":0,"scy":"auto","net":"tcp","type":"http","host":"cdn.example.com","path":"/h","tls":"tls","sni":"cdn.example.com","alpn":["h2","http/1.1"]}"""
        val b64 = Parser.parseUri("vmess://" + b64(json))
        assertNotNull(b64)
        assertEquals(8443, b64!!.port)
        assertEquals("h2,http/1.1", b64.alpn)
        assertEquals("http", b64.headerType)
        assertEquals("cdn.example.com", b64.hostHeader)

        val plain = Parser.parseUri("vmess://" + json)
        assertNotNull(plain)
        assertEquals(ProtocolType.VMESS, plain!!.protocol)
        assertEquals("numeric", plain.name)
    }

    @Test
    fun parsesHtmlEscapedAmpersandInQuery() {
        val p = Parser.parseUri("vless://uuid1@a.com:443?security=tls&amp;sni=s.example.com&amp;type=ws&amp;path=%2Fws#html")
        assertNotNull(p)
        assertEquals("tls", p!!.security)
        assertEquals("s.example.com", p.sni)
        assertEquals("ws", p.network)
        assertEquals("/ws", p.path)
    }

    @Test
    fun parsesShadowsocksPlainSip002() {
        val plain = Parser.parseUri("ss://aes-256-gcm:plain-pass@ss.example.com:8388#sip002-plain")
        assertNotNull(plain)
        assertEquals("plain-pass", plain!!.password)
        assertEquals("aes-256-gcm", plain.method)
        val withPlugin = Parser.parseUri("ss://" + b64("aes-256-gcm:pw") + "@ss.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp#plugin")
        assertNotNull(withPlugin)
        assertEquals("pw", withPlugin!!.password)
    }

    @Test
    fun parsesWireGuardUri() {
        val uri = "wireguard://cHJpdmF0ZS1rZXk%3D@wg.example.com:51820?publickey=cHVibGljLWtleQ%3D%3D&address=10.0.0.2%2F32&reserved=1%2C2%2C3&mtu=1420&keepalive=25#WG%20Node"
        val p = Parser.parseUri(uri)
        assertNotNull(p)
        p!!
        assertEquals(ProtocolType.WIREGUARD, p.protocol)
        assertEquals("wg.example.com", p.host)
        assertEquals(51820, p.port)
        assertEquals("cHJpdmF0ZS1rZXk=", p.privateKey)
        assertEquals("cHVibGljLWtleQ==", p.peerPublicKey)
        assertEquals("10.0.0.2/32", p.localAddress)
        assertEquals("1,2,3", p.reserved)
        assertEquals(1420, p.mtu)
        assertEquals(25, p.keepalive)
        assertEquals("WG Node", p.name)
    }

    @Test
    fun reportCountsAddedAndSkippedWithReasons() {
        val body = listOf(
            "vless://uuid1@a.example.com:443?security=tls#ok1",
            "trojan://pw@b.example.com:443#ok2",
            "hy2://pass@h.example.com:443?insecure=1#h1",
            "hy2://pass2@h2.example.com:443#h2",
            "tuic://uuid:pass@t.example.com:443#t1",
            "not a valid link at all"
        ).joinToString("\n")
        val report = Parser.parseContentReport(body)
        assertEquals(2, report.added)
        assertEquals(4, report.skippedCount)
        assertTrue(report.skipped.any { it.scheme == "hy2" })
        assertTrue(report.skipped.any { it.scheme == "tuic" })
        val summary = report.summary()
        assertTrue(summary.startsWith("Added: 2, Skipped: 4"))
        assertTrue(summary.contains("hy2 ×2"))
    }

    @Test
    fun keepsEveryProfileWhenRemarksRepeat() {
        val body = listOf(
            "vless://uuid-a@a.example.com:443?security=tls#Same Name",
            "vless://uuid-b@b.example.com:443?security=tls#Same Name",
            "vless://uuid-c@c.example.com:443?security=tls#Same Name"
        ).joinToString("\n")
        val report = Parser.parseContentReport(body)
        assertEquals(3, report.added)
        assertEquals(3, report.profiles.map { it.id }.toSet().size)
        assertEquals(setOf("a.example.com", "b.example.com", "c.example.com"), report.profiles.map { it.host }.toSet())
        assertEquals(3, report.profiles.map { it.uuid }.toSet().size)
    }

    @Test
    fun base64GarbageReportsSkippedBase64() {
        val report = Parser.parseContentReport("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=")
        assertEquals(0, report.added)
        assertTrue(report.skippedCount >= 1)
    }

    @Test
    fun parsesPcsAndVcnFromShareLinks() {
        val hash = "54807151BD83523FEE9081F08D708AECB59A3F3E75F154D7E96D35F51149FF8E"
        val vless = Parser.parseUri("vless://uuid@a.com:443?security=tls&pcs=$hash&vcn=test.dom.com#p")!!
        assertEquals(hash, vless.pinnedPeerCertSha256)
        assertEquals("test.dom.com", vless.verifyPeerCertByName)

        val trojan = Parser.parseUri("trojan://pw@b.com:443?pcs=$hash&vcn=b.com#t")!!
        assertEquals(hash, trojan.pinnedPeerCertSha256)
        assertEquals("b.com", trojan.verifyPeerCertByName)

        val vmessJson = """{"v":"2","ps":"vm","add":"c.com","port":"443","id":"uuid-vmess","aid":"0","scy":"auto","net":"ws","type":"none","host":"c.com","path":"/p","tls":"tls","sni":"c.com","pcs":"$hash","vcn":"c.com"}"""
        val vmess = Parser.parseUri("vmess://" + b64(vmessJson))!!
        assertEquals(hash, vmess.pinnedPeerCertSha256)
        assertEquals("c.com", vmess.verifyPeerCertByName)

        val plain = Parser.parseUri("vless://uuid@a.com:443?security=tls#plain")!!
        assertNull(plain.pinnedPeerCertSha256)
        assertNull(plain.verifyPeerCertByName)
    }
}
