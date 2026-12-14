package com.jianbin.vpn

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class RulesSpeedProtocolsTest {
    @Test fun decideBuiltin() {
        assertEquals(RuleAction.DIRECT, RuleEngine.decide("www.baidu.com", emptyList()).first)
        assertEquals(RuleAction.DIRECT, RuleEngine.decide("a.b.cn", emptyList()).first)
        assertEquals(RuleAction.PROXY, RuleEngine.decide("www.youtube.com", emptyList()).first)
        assertEquals(RuleAction.DIRECT, RuleEngine.decide("192.168.1.1", emptyList()).first)
        assertEquals(RuleAction.PROXY, RuleEngine.decide("8.8.8.8", emptyList()).first)
    }
    @Test fun decideCustomPriority() {
        val rules = listOf(
            ProxyRule(RuleType.DOMAIN_SUFFIX, "baidu.com", RuleAction.PROXY),
            ProxyRule(RuleType.DOMAIN_KEYWORD, "video", RuleAction.REJECT),
            ProxyRule(RuleType.IP_CIDR, "8.8.8.0/24", RuleAction.DIRECT)
        )
        assertEquals(RuleAction.PROXY, RuleEngine.decide("www.baidu.com", rules).first)
        assertEquals(RuleAction.REJECT, RuleEngine.decide("myvideo.example.com", rules).first)
        assertEquals(RuleAction.DIRECT, RuleEngine.decide("8.8.8.8", rules).first)
    }
    @Test fun complement() {
        val all = RuleEngine.complementCidrs(emptyList())
        assertEquals(listOf("0.0.0.0/0"), all)
        val ex = RuleEngine.complementCidrs(listOf("192.168.0.0/16"))
        assertTrue(ex.none { RuleEngine.ipInCidr("192.168.1.1", it) })
        assertTrue(ex.any { RuleEngine.ipInCidr("8.8.8.8", it) })
        assertTrue(ex.any { RuleEngine.ipInCidr("192.167.1.1", it) })
        // 全覆盖校验：随机IP要么在补集要么在排除段
        for (ip in listOf("1.2.3.4", "10.0.0.1", "172.16.5.5", "223.5.5.5", "255.255.255.255")) {
            val inComp = RuleEngine.complementCidrs(RuleEngine.privateCidrs + RuleEngine.cnCidrs).any { RuleEngine.ipInCidr(ip, it) }
            val inEx = (RuleEngine.privateCidrs + RuleEngine.cnCidrs).any { RuleEngine.ipInCidr(ip, it) }
            assertTrue("$ip coverage", inComp xor inEx)
        }
    }
    @Test fun applyModes() {
        val cfg = "[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = h:51820\nAllowedIPs = 0.0.0.0/0\n"
        val global = RuleEngine.applyToConfig(cfg, ProxyMode.GLOBAL, lanBypass = false, ipv6 = true, dns = "1.1.1.1", excludedApps = setOf("com.tencent.mm"))
        assertTrue(global.contains("AllowedIPs = 0.0.0.0/0, ::/0"))
        assertTrue(global.contains("DNS = 1.1.1.1"))
        assertTrue(global.contains("ExcludedApplications = com.tencent.mm"))
        val rule = RuleEngine.applyToConfig(cfg, ProxyMode.RULE, true, false, null, emptySet())
        assertFalse(rule.contains("AllowedIPs = 0.0.0.0/0"))
        assertTrue(rule.contains("AllowedIPs = "))
    }
    @Test fun speedMath() {
        assertEquals(80.0, SpeedMath.mbps(10_000_000, 1000), 0.01)
        assertEquals(0.0, SpeedMath.mbps(0, 1000), 0.0)
        val nodes = listOf(
            NodeConfig("a", "A", "h:1", "", latencyMs = 200),
            NodeConfig("b", "B", "h:2", "", latencyMs = -1),
            NodeConfig("c", "C", "h:3", "", latencyMs = 50)
        )
        assertEquals(listOf("C", "A", "B"), SpeedMath.sortByLatency(nodes).map { it.name })
        assertEquals("C", SpeedMath.fastest(nodes)?.name)
    }
    @Test fun parseVlessReality() {
        val n = ProtocolParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555@jp.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=ab12&type=tcp&flow=xtls-rprx-vision#%E6%97%A5%E6%9C%AC-01")!!
        assertEquals("vless", n.protocol); assertEquals("jp.example.com", n.server); assertEquals(443, n.port)
        assertEquals("reality", n.security); assertEquals("PUBKEY", n.publicKey); assertEquals("日本-01", n.name)
        val json = SingBoxConfig.build(n, ProxyMode.RULE, emptyList())
        assertTrue(json.contains("geosite-cn")); assertTrue(json.contains("\"reality\""))
        assertTrue(json.contains("xtls-rprx-vision")); assertTrue(json.contains("default_domain_resolver"))
    }
    @Test fun parseTrojanSsVmess() {
        val t = ProtocolParser.parseLink("trojan://secret@hk.example.com:443?sni=hk.example.com#香港")!!
        assertEquals("trojan", t.protocol); assertEquals("secret", t.password)
        val userInfo = Base64.getEncoder().encodeToString("aes-256-gcm:pw123".toByteArray())
        val ss = ProtocolParser.parseLink("ss://$userInfo@sg.example.com:8388#新加坡")!!
        assertEquals("shadowsocks", ss.protocol); assertEquals("aes-256-gcm", ss.method); assertEquals(8388, ss.port)
        val vmessJson = """{"v":"2","ps":"美国","add":"us.example.com","port":"443","id":"uuid-1","aid":"0","net":"ws","host":"cdn.example.com","path":"/ws","tls":"tls"}"""
        val vm = ProtocolParser.parseLink("vmess://" + Base64.getEncoder().encodeToString(vmessJson.toByteArray()))!!
        assertEquals("vmess", vm.protocol); assertEquals("ws", vm.network); assertEquals("tls", vm.security)
    }
    @Test fun parseClashYaml() {
        val yaml = """
            proxies:
              - name: 日本VLESS
                type: vless
                server: jp.example.com
                port: 443
                uuid: uuid-9
                tls: true
                servername: jp.example.com
                network: ws
                ws-opts:
                  path: /ray
                  headers:
                    Host: cdn.example.com
              - name: 香港SS
                type: ss
                server: hk.example.com
                port: 8388
                cipher: aes-128-gcm
                password: pw
            proxy-groups:
              - name: 自动
        """.trimIndent()
        val list = ProtocolParser.parseClashYaml(yaml)
        assertEquals(2, list.size)
        assertEquals("vless", list[0].protocol); assertEquals("/ray", list[0].path)
        assertEquals("cdn.example.com", list[0].host)
        assertEquals("shadowsocks", list[1].protocol)
    }
    @Test fun subscriptionLinksAndBase64() {
        val links = "vless://u@a.example.com:443#A\ntrojan://p@b.example.com:443#B"
        assertEquals(2, ProtocolParser.parseSubscription(links).size)
        val b64 = Base64.getEncoder().encodeToString(links.toByteArray())
        assertEquals(2, ProtocolParser.parseSubscription(b64).size)
        // ConfigParser 统一入口
        val nodes = ConfigParser.parseMany(links)
        assertEquals(2, nodes.size); assertEquals("vless", nodes[0].protocol)
    }
}
