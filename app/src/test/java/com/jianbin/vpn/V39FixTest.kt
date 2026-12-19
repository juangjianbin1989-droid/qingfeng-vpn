package com.jianbin.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class V39FixTest {
    @Test fun socksHttpWhitelist() {
        val socks = ProtocolParser.parseLink("socks5://user:pw@proxy.example.com:1080#S1")!!
        assertEquals("socks", socks.protocol)
        assertNull(socks.unsupportedReason())
        assertTrue(socks.raw.isNotBlank())
        val http = ProtocolParser.parseLink("http://proxy.example.com:8080#H1")!!
        assertNull(http.unsupportedReason())
        val https = ProtocolParser.parseLink("https://user:pw@proxy.example.com:8443#H2")!!
        assertEquals("tls", https.security)
        assertNull(https.unsupportedReason())
        val socksTls = socks.copy(security = "tls")
        assertNotNull(socksTls.unsupportedReason())
    }

    @Test fun clashSocks5Username() {
        val yaml = """
            proxies:
              - name: S1
                type: socks5
                server: proxy.example.com
                port: 1080
                username: alice
                password: pw
              - name: H1
                type: http
                server: proxy2.example.com
                port: 8080
                username: bob
                password: pw2
                tls: true
        """.trimIndent()
        val nodes = ProtocolParser.parseClashYaml(yaml)
        assertEquals(2, nodes.size)
        assertEquals("socks", nodes[0].protocol)
        assertEquals("alice", nodes[0].uuid)
        assertNull(nodes[0].unsupportedReason())
        assertEquals("http", nodes[1].protocol)
        assertEquals("bob", nodes[1].uuid)
        assertNull(nodes[1].unsupportedReason())
    }

    @Test fun socksHttpToLinkRoundTrip() {
        val pn = ProxyNode("socks", "S 1", "proxy.example.com", 1080,
            uuid = "u@x", password = "p:ss#")
        val link = pn.toLink()
        assertTrue(link.startsWith("socks5://"))
        val back = ProtocolParser.parseLink(link)!!
        assertEquals("socks", back.protocol)
        assertEquals("u@x", back.uuid)
        assertEquals("p:ss#", back.password)
        val https = ProxyNode("http", "H1", "proxy.example.com", 8443,
            uuid = "u", password = "p", security = "tls")
        val back2 = ProtocolParser.parseLink(https.toLink())!!
        assertEquals("tls", back2.security)
        assertNull(back2.unsupportedReason())
        // Clash 来源 raw 为空的 socks 备份导出不为空行
        val node = NodeConfig("1", "S1", "proxy.example.com:1080",
            pn.copy(raw = "").toJson(), protocol = "socks")
        assertTrue(node.exportText().startsWith("socks5://"))
        // 不支持协议占位导出注释行，不静默丢
        val bad = NodeConfig("2", "SSR1", "h.example.com:443",
            ProxyNode("ssr", "SSR1", "h.example.com", 443,
                extraUnsupported = "ssr暂不支持").toJson(), protocol = "ssr")
        assertTrue(bad.exportText().startsWith("# 未导出"))
    }

    @Test fun surgeParseValidate() {
        val text = """
            [Proxy]
            HK = ss, hk.example.com, 8388, encrypt-method=aes-256-gcm, password=pw
            [Proxy Group]
            Auto = smart, HK
            [Rule]
            DOMAIN-SUFFIX,nodot,Auto
            IP-CIDR,999.0.0.0/24,DIRECT
            DOMAIN-KEYWORD,a/b,PROXY
            GEOIP,US,PROXY
            FINAL,DIRECT
            DOMAIN-SUFFIX,YouTube.COM,Auto
            GEOIP,CN,DIRECT
        """.trimIndent()
        val p = SurgeConfig.parse(text)
        assertEquals(2, p.rules.size)
        assertEquals(5, p.errors.size)
        assertTrue(p.warnings.any { it.contains("smart") })
        assertEquals(GroupType.URL_TEST, p.groups[0].type)
    }

    @Test fun surgeExportNoDowngrade() {
        val reality = ProxyNode("vless", "R1", "r.example.com", 443,
            uuid = "11111111-2222-3333-4444-555555555555", security = "reality",
            publicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", sni = "r.example.com")
        val wg = NodeConfig("w", "WG1", "wg.example.com:51820",
            "[Interface]\nPrivateKey = x", protocol = "wireguard")
        val ss = ProxyNode("shadowsocks", "SS1", "ss.example.com", 8388,
            password = "pw", method = "aes-256-gcm")
        val socks = ProxyNode("socks", "SK1", "sk.example.com", 1080, uuid = "u", password = "p")
        val nodes = listOf(
            NodeConfig("r", "R1", "r.example.com:443", reality.toJson(), protocol = "vless"),
            wg,
            NodeConfig("s", "SS1", "ss.example.com:8388", ss.toJson(), protocol = "shadowsocks"),
            NodeConfig("k", "SK1", "sk.example.com:1080", socks.toJson(), protocol = "socks"))
        val groups = listOf(PolicyGroup("智能选择", GroupType.SMART, listOf("SS1")))
        val rules = listOf(ProxyRule(RuleType.GEOSITE_CN, "cn", RuleAction.DIRECT),
            ProxyRule(RuleType.GEOIP_CN, "cn", RuleAction.DIRECT))
        val result = SurgeConfig.exportWithReport(nodes, groups, rules)
        assertTrue(result.text.contains("# 参数不全，未导出"))
        assertTrue(result.text.contains("SS1 = ss,"))
        assertTrue(result.text.contains("SK1 = socks5,"))
        assertTrue(result.text.contains("智能选择 = url-test"))
        assertTrue(result.text.contains("# 未导出（GEOSITE,CN"))
        assertEquals(3, result.skipped)
        val back = SurgeConfig.parse(result.text)
        assertTrue(back.nodes.none { it.protocol == "vless" })
        assertEquals(2, back.nodes.size)
        assertEquals(1, back.rules.size)
    }

    @Test fun groupNameRescueAndHostsPreset() {
        val longName = "组".repeat(100)
        val raw = PolicyGroups.serialize(listOf(PolicyGroup(longName, GroupType.SELECT, listOf("A"))))
        assertEquals(1, PolicyGroups.parse(raw).size)
        val tooLong = PolicyGroups.serialize(
            listOf(PolicyGroup("组".repeat(129), GroupType.SELECT, listOf("A"))))
        assertTrue(PolicyGroups.parse(tooLong).isEmpty())
        assertNull(DnsValidate.validateHostsEntry("*.testflight.apple.com", "8.8.4.4"))
    }

    @Test fun parseHistDirty() {
        val hist = TrafficStats.parseHist(
            "2026-12-01 100\nx 123\n2026 1\n\n2026-12-02 abc\n2026-12-03 300")
        assertEquals(listOf("12-01" to 100L, "12-02" to 0L, "12-03" to 300L), hist)
    }
}
