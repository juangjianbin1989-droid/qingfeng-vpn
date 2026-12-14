package com.jianbin.vpn

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

/** v2.6 逐项检查修复回归 */
class V26Test {
    @Test fun clashNodeBackupRoundtrip() {
        // Clash 导入节点 raw 为空，旧版备份导出 JSON 恢复 0 个
        val yaml = """
            proxies:
              - {name: A, type: vless, server: a.example.com, port: 443, uuid: u1, network: ws, tls: true, servername: a.example.com, ws-opts: {path: /abc, headers: {Host: a.example.com}}}
              - {name: B, type: trojan, server: b.example.com, port: 443, password: pw, sni: b.example.com}
              - {name: C, type: ss, server: c.example.com, port: 8388, cipher: aes-256-gcm, password: pw2}
              - {name: D, type: hysteria2, server: d.example.com, port: 443, password: pw3, sni: d.example.com, ports: 20000-30000, up: 50, down: 100}
              - {name: E, type: tuic, server: e.example.com, port: 443, uuid: u2, password: pw4, sni: e.example.com}
              - {name: F, type: anytls, server: f.example.com, port: 8443, password: pw5, sni: f.example.com}
              - {name: G, type: vmess, server: g.example.com, port: 443, uuid: u3, alterId: 0, cipher: auto, network: ws, tls: true, servername: g.example.com, ws-opts: {path: /vm, headers: {Host: g.example.com}}}
        """.trimIndent()
        val nodes = ConfigParser.parseMany(yaml)
        assertEquals(7, nodes.size)
        val exported = nodes.joinToString("\n") { it.exportText() }
        val back = ConfigParser.parseMany(exported)
        assertEquals(7, back.size)
        assertEquals(nodes.map { it.protocol }.toSet(), back.map { it.protocol }.toSet())
        // 关键字段恢复
        val a = proxyNodeFromJson(back.first { it.name == "A" }.configText)!!
        assertEquals("/abc", a.path); assertEquals("a.example.com", a.host); assertEquals("ws", a.network)
        val d = proxyNodeFromJson(back.first { it.name == "D" }.configText)!!
        assertEquals("20000-30000", d.serverPorts); assertEquals(50, d.upMbps)
    }

    @Test fun nestedGroupsExpand() {
        val yaml = """
            proxies:
              - {name: N1, type: vless, server: a.example.com, port: 443, uuid: u1}
              - {name: N2, type: vless, server: b.example.com, port: 443, uuid: u2}
            proxy-groups:
              - name: 节点选择
                type: select
                proxies: [自动选择, DIRECT, N2]
              - name: 自动选择
                type: url-test
                proxies: [N1, N2]
        """.trimIndent()
        val (nodes, groups) = ConfigParser.parseAll(yaml)
        val sel = groups.first { it.name == "节点选择" }
        assertEquals(listOf("N1", "N2"), sel.memberNames)
        assertNotNull(sel.resolve(nodes, null))
        // 订阅组与内置组同名不被吞
        val custom = listOf(PolicyGroup("延迟优选", GroupType.URL_TEST, listOf("N1")))
        val all = PolicyGroups.all(custom)
        assertEquals(1, all.count { it.name == "延迟优选" })
        assertEquals(listOf("N1"), all.first { it.name == "延迟优选" }.memberNames)
    }

    @Test fun clashWsHeadersBeforePath() {
        val yaml = """
            proxies:
              - name: C
                type: trojan
                server: c.example.com
                port: 443
                password: pw
                network: ws
                sni: c.example.com
                ws-opts:
                  headers:
                    Host: c.example.com
                  path: /xyz
        """.trimIndent()
        val c = ProtocolParser.parseClashYaml(yaml)[0]
        assertEquals("/xyz", c.path)
        assertEquals("c.example.com", c.host)
    }

    @Test fun globalModeIgnoresCustomRules() {
        val n = ProtocolParser.parseLink("vless://u@a.example.com:443#A")!!
        val rules = listOf(ProxyRule(RuleType.DOMAIN_SUFFIX, "baidu.com", RuleAction.DIRECT))
        assertFalse(SingBoxConfig.build(n, ProxyMode.GLOBAL, rules).contains("baidu.com"))
        assertTrue(SingBoxConfig.build(n, ProxyMode.RULE, rules).contains("baidu.com"))
        // 局域网绕过开关
        assertTrue(SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList(), lanBypass = true).contains("ip_is_private"))
        assertFalse(SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList(), lanBypass = false).contains("ip_is_private"))
    }

    @Test fun unsupportedTransportAndQuic() {
        // v3.4: 核心 lx 带 with_xhttp，xhttp 已支持（uuid 需合法）
        val x = ProtocolParser.parseLink("vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls&type=xhttp&path=/xh#X")!!
        assertNull(x.unsupportedReason())
        val q = ProtocolParser.parseLink("vless://123e4567-e89b-12d3-a456-426614174000@a.example.com:443?security=tls&type=quic#Q")!!
        assertNull(q.unsupportedReason())
        assertTrue(SingBoxConfig.build(q, ProxyMode.GLOBAL, emptyList()).contains("\"type\":\"quic\""))
    }

    @Test fun hy2PortsAndTuicZeroRtt() {
        val hy = ProtocolParser.parseLink(
            "hysteria2://pw@c.example.com:443?sni=c.example.com&ports=20000-30000,40000&up=50&down=100#C")!!
        val json = SingBoxConfig.build(hy, ProxyMode.GLOBAL, emptyList())
        assertTrue(json.contains("server_ports"))
        assertTrue(json.contains("20000:30000"))
        assertTrue(json.contains("\"up_mbps\":50"))
        val tu = ProtocolParser.parseLink("tuic://u:pw@d.example.com:443?sni=d.example.com&reduce_rtt=1#D")!!
        assertTrue(tu.zeroRtt)
        assertTrue(SingBoxConfig.build(tu, ProxyMode.GLOBAL, emptyList()).contains("\"zero_rtt_handshake\":true"))
    }

    @Test fun backupMetaRoundtrip() {
        val rules = listOf(ProxyRule(RuleType.DOMAIN_SUFFIX, "example.com", RuleAction.DIRECT))
        val groups = listOf(PolicyGroup("日本优选", GroupType.URL_TEST, listOf("A", "B")))
        val text = "#QINGFENG-BACKUP v1\n" +
            "#QINGFENG-RULES " + Base64.getEncoder().encodeToString(
                rules.joinToString("\n") { it.serialize() }.toByteArray()) + "\n" +
            "#QINGFENG-GROUPS " + Base64.getEncoder().encodeToString(
                PolicyGroups.serialize(groups).toByteArray()) + "\n" +
            "vless://u@a.example.com:443#A"
        val (r2, g2) = ConfigParser.parseBackupMeta(text)
        assertEquals(rules, r2)
        assertEquals(groups, g2)
        assertEquals(1, ConfigParser.parseMany(text).size)
    }

    @Test fun dnsDirectUsesPlainAndDotPort() {
        val n = ProtocolParser.parseLink("vless://u@a.example.com:443#A")!!
        val j1 = SingBoxConfig.build(n, ProxyMode.RULE, emptyList(), DnsOptions(plainDns = "1.1.1.1, 1.0.0.1"))
        assertTrue(j1.contains("\"server\":\"1.1.1.1\""))
        val j2 = SingBoxConfig.build(n, ProxyMode.RULE, emptyList(), DnsOptions(dot = "tls://dns.example.com:8853"))
        assertTrue(j2.contains("\"server\":\"dns.example.com\""))
        assertTrue(j2.contains("\"server_port\":8853"))
    }
}
