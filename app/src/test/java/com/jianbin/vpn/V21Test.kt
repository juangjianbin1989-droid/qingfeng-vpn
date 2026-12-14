package com.jianbin.vpn

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class V21Test {
    @Test fun parseHysteria2Tuic() {
        val hy = ProtocolParser.parseLink(
            "hysteria2://pw123@jp.example.com:443?sni=jp.example.com&obfs=salamander&obfs-password=ob1&insecure=1#日本HY2")!!
        assertEquals("hysteria2", hy.protocol); assertEquals("pw123", hy.password)
        assertEquals("salamander", hy.obfs); assertTrue(hy.insecure)
        val tu = ProtocolParser.parseLink(
            "tuic://uuid-1:pw2@hk.example.com:443?sni=hk.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3#香港TUIC")!!
        assertEquals("tuic", tu.protocol); assertEquals("uuid-1", tu.uuid); assertEquals("bbr", tu.congestion)
        val cfg = SingBoxConfig.build(hy, ProxyMode.RULE, emptyList(), DnsOptions(doh = "https://cloudflare-dns.com/dns-query"))
        assertTrue(cfg.contains("\"hysteria2\"")); assertTrue(cfg.contains("geosite-cn"))
        assertTrue(cfg.contains("dns-remote")); assertTrue(cfg.contains("hijack-dns"))
        val cfg2 = SingBoxConfig.build(tu, ProxyMode.GLOBAL, emptyList())
        assertTrue(cfg2.contains("\"tuic\"")); assertFalse(cfg2.contains("geosite-cn"))
    }
    @Test fun clashGroupsAndTypes() {
        val yaml = """
            proxies:
              - {name: 日本HY2, type: hysteria2, server: jp.example.com, port: 443, password: pw, sni: jp.example.com}
              - name: 香港TUIC
                type: tuic
                server: hk.example.com
                port: 443
                uuid: uuid-9
                password: pw2
                congestion-controller: bbr
            proxy-groups:
              - name: 延迟优选组
                type: url-test
                proxies:
                  - 日本HY2
                  - 香港TUIC
              - name: 手动组
                type: select
                proxies: [日本HY2, 香港TUIC]
            rules:
              - MATCH,手动组
        """.trimIndent()
        val (nodes, groups) = ConfigParser.parseAll(yaml)
        assertEquals(2, nodes.size)
        assertEquals("hysteria2", nodes[0].protocol); assertEquals("tuic", nodes[1].protocol)
        assertEquals(2, groups.size)
        assertEquals(GroupType.URL_TEST, groups[0].type)
        assertEquals(listOf("日本HY2", "香港TUIC"), groups[0].memberNames)
        assertEquals(GroupType.SELECT, groups[1].type)
    }
    @Test fun groupResolve() {
        val nodes = listOf(
            NodeConfig("a", "A", "h:1", "", latencyMs = 200),
            NodeConfig("b", "B", "h:2", "", latencyMs = 50),
            NodeConfig("c", "C", "h:3", "", latencyMs = -1))
        assertEquals("B", PolicyGroup("g", GroupType.URL_TEST, builtin = true).resolve(nodes, "a")?.name)
        // v3.4: FALLBACK 有延迟数据时用最快可达
        assertEquals("B", PolicyGroup("g", GroupType.FALLBACK, builtin = true).resolve(nodes, null)?.name)
        assertEquals("A", PolicyGroup("g", GroupType.FALLBACK, builtin = true).resolve(nodes, null, tried = setOf("b"))?.name)
        assertEquals("A", PolicyGroup("g", GroupType.LOAD_BALANCE, builtin = true).resolve(nodes, null, rrCounter = 0)?.name)
        assertEquals("B", PolicyGroup("g", GroupType.LOAD_BALANCE, builtin = true).resolve(nodes, null, rrCounter = 1)?.name)
        assertEquals("C", PolicyGroup("g", GroupType.LOAD_BALANCE, builtin = true).resolve(nodes, null, rrCounter = 5)?.name)
        assertEquals("C", PolicyGroup("g", GroupType.SELECT, builtin = true).resolve(nodes, "c")?.name)
        // 成员限定
        assertEquals("B", PolicyGroup("g", GroupType.URL_TEST, listOf("B", "C")).resolve(nodes, null)?.name)
        // 序列化往返
        val gs = listOf(PolicyGroup("日本优选", GroupType.URL_TEST, listOf("A", "B")))
        assertEquals(gs, PolicyGroups.parse(PolicyGroups.serialize(gs)))
    }
    @Test fun ruleGroupAndValidate() {
        val r = ProxyRule(RuleType.DOMAIN_SUFFIX, "youtube.com", RuleAction.PROXY, "延迟优选")
        assertEquals(r, ProxyRule.parse(r.serialize()))
        // 旧格式兼容
        assertEquals("", ProxyRule.parse("DOMAIN_SUFFIX|a.com|DIRECT")?.group)
        assertNull(ProxyRule.validate(RuleType.DOMAIN_SUFFIX, "example.com"))
        assertNotNull(ProxyRule.validate(RuleType.DOMAIN_SUFFIX, "nodot"))
        assertNotNull(ProxyRule.validate(RuleType.IP_CIDR, "abc"))
        assertNull(ProxyRule.validate(RuleType.IP_CIDR, "1.2.3.0/24"))
        assertNotNull(ProxyRule.validate(RuleType.DOMAIN_KEYWORD, "a|b"))
    }
    @Test fun singBoxDnsSplitHostsGroupOutbound() {
        val n = ProtocolParser.parseLink("vless://u@a.example.com:443#A")!!
        val gn = ProtocolParser.parseLink("trojan://p@b.example.com:443#B")!!
        val rules = listOf(ProxyRule(RuleType.DOMAIN_SUFFIX, "youtube.com", RuleAction.PROXY, "延迟优选"))
        val json = SingBoxConfig.build(n, ProxyMode.RULE, rules,
            DnsOptions(doh = "https://cloudflare-dns.com/dns-query", split = true,
                hosts = mapOf("nas.local" to "192.168.1.10")),
            mapOf("延迟优选" to gn))
        assertTrue(json.contains("group:延迟优选"))
        assertTrue(json.contains("223.5.5.5"))
        assertTrue(json.contains("cloudflare-dns.com"))
        assertTrue(json.contains("nas.local"))
        assertTrue(json.contains("geosite-cn"))
    }
    @Test fun mixedImportAndExportRoundtrip() {
        val wg = "# WG1\n[Interface]\nPrivateKey = aaa=\n[Peer]\nEndpoint = jp.example.com:51820\n"
        val link = "vless://u@a.example.com:443#A"
        val nodes = ConfigParser.parseMany(wg + "\n" + link)
        assertEquals(2, nodes.size)
        val exported = nodes.joinToString("\n") { it.exportText() }
        val back = ConfigParser.parseMany(exported)
        assertEquals(2, back.size)
        assertEquals(setOf("wireguard", "vless"), back.map { it.protocol }.toSet())
    }
    @Test fun singBoxDnsHostsSplit() {
        val hy = ProtocolParser.parseLink("hy2://pw@jp.example.com:443#H")!!
        val json = SingBoxConfig.build(hy, ProxyMode.RULE, emptyList(),
            DnsOptions(dot = "one.one.one.one", split = true, hosts = mapOf("router.local" to "192.168.1.1")))
        assertTrue(json.contains("\"tls\"")); assertTrue(json.contains("dns-hosts"))
        assertTrue(json.contains("router.local")); assertTrue(json.contains("dns-direct"))
    }
    @Test fun hy2TrailingSlashAndAnyTls() {
        // 真实订阅实测：hysteria2 链接端口后带斜杠 host:443/?insecure=1
        val hy = ProtocolParser.parseLink("hysteria2://pw@jp.example.com:443/?insecure=1&sni=jp.example.com#H")!!
        assertEquals("hysteria2", hy.protocol); assertEquals(443, hy.port); assertTrue(hy.insecure)
        val at = ProtocolParser.parseLink("anytls://pw2@hk.example.com:8443?insecure=1&sni=hk.example.com&fp=chrome#A")!!
        assertEquals("anytls", at.protocol); assertEquals(8443, at.port)
        val cfg = SingBoxConfig.build(at, ProxyMode.RULE, emptyList())
        assertTrue(cfg.contains("\"anytls\"")); assertTrue(cfg.contains("hk.example.com"))
        val yaml = "proxies:\n  - {name: A1, type: anytls, server: hk.example.com, port: 8443, password: pw, sni: hk.example.com, skip-cert-verify: true}\n"
        val nodes = ConfigParser.parseMany(yaml)
        assertEquals(1, nodes.size); assertEquals("anytls", nodes[0].protocol)
    }
}
