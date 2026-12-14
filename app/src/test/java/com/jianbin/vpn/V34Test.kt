package com.jianbin.vpn

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** v3.4 全细节修复回归 */
class V34Test {
    private fun node() = ProxyNode(name = "t", protocol = "vless",
        server = "example.com", port = 443,
        uuid = "11111111-2222-3333-4444-555555555555",
        security = "tls", sni = "example.com")

    @Test fun mixedForcedProxyBeforeCustom() {
        val rules = listOf(
            ProxyRule(RuleType.DOMAIN_SUFFIX, "gstatic.com", RuleAction.DIRECT))
        val root = JSONObject(SingBoxConfig.build(node(), ProxyMode.RULE, rules,
            mixedUser = "u", mixedPassword = "p"))
        val rr = root.getJSONObject("route").getJSONArray("rules")
        var mixedIdx = -1; var customIdx = -1; var hijackIdx = -1
        for (i in 0 until rr.length()) {
            val r = rr.getJSONObject(i)
            if (r.optJSONArray("inbound")?.optString(0) == "mixed-in") {
                mixedIdx = i; assertEquals("proxy", r.getString("outbound"))
            }
            if (r.optJSONArray("domain_suffix")?.optString(0) == "gstatic.com")
                customIdx = i
            if (r.optString("action") == "hijack-dns") hijackIdx = i
        }
        assertTrue(mixedIdx > hijackIdx && mixedIdx < customIdx)
        assertEquals("warn", root.getJSONObject("log").getString("level"))
    }

    @Test fun ipv6RejectBeforeCustomAndLan() {
        val rules = listOf(
            ProxyRule(RuleType.IP_CIDR, "2001:db8::/32", RuleAction.DIRECT))
        val root = JSONObject(SingBoxConfig.build(node(), ProxyMode.RULE, rules))
        val rr = root.getJSONObject("route").getJSONArray("rules")
        var v6Idx = -1; var customIdx = -1; var lanIdx = -1
        for (i in 0 until rr.length()) {
            val r = rr.getJSONObject(i)
            if (r.optInt("ip_version") == 6) v6Idx = i
            if (r.has("ip_cidr")) customIdx = i
            if (r.optBoolean("ip_is_private")) lanIdx = i
        }
        assertTrue(v6Idx in 0 until customIdx && v6Idx < lanIdx)
    }

    @Test fun dnsRulesFollowCustomOrder() {
        val rules = listOf(
            ProxyRule(RuleType.DOMAIN_SUFFIX, "example.com", RuleAction.PROXY),
            ProxyRule(RuleType.DOMAIN_SUFFIX, "example.com", RuleAction.DIRECT),
            ProxyRule(RuleType.DOMAIN_KEYWORD, "ads", RuleAction.DIRECT))
        val root = JSONObject(SingBoxConfig.build(node(), ProxyMode.RULE, rules))
        val dr = root.getJSONObject("dns").getJSONArray("rules")
        val first = (0 until dr.length()).map { dr.getJSONObject(it) }
            .first { it.optJSONArray("domain_suffix")?.optString(0) == "example.com" }
        assertEquals("dns-remote", first.getString("server"))
        val kw = (0 until dr.length()).map { dr.getJSONObject(it) }
            .first { it.has("domain_keyword") }
        assertEquals("dns-direct", kw.getString("server"))
    }

    @Test fun xhttpSupportedAndGenerated() {
        val x = ProtocolParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555@a.example.com:443" +
                "?security=tls&type=xhttp&path=/xh&host=h.example.com&mode=stream-up#X")!!
        assertNull(x.unsupportedReason())
        val cfg = SingBoxConfig.build(x, ProxyMode.GLOBAL, emptyList())
        assertTrue(cfg.contains("\"type\":\"xhttp\""))
        assertTrue(cfg.contains("\"mode\":\"stream-up\""))
    }

    @Test fun decKeepsLiteralPlusAndLastAt() {
        val t = ProtocolParser.parseLink(
            "trojan://p+w@x@a.example.com:443?security=tls&path=/a+b#T")!!
        assertEquals("p+w@x", t.password)
        assertEquals("/a+b", t.path)
    }

    @Test fun vmessUnknownSecurityBlocked() {
        val json = """{"v":"2","ps":"v","add":"a.example.com","port":"443",
            "id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto",
            "net":"tcp","type":"none","security":"xtls"}"""
        val link = "vmess://" + java.util.Base64.getEncoder()
            .encodeToString(json.toByteArray())
        val n = ProtocolParser.parseLink(link)!!
        assertNotNull(n.unsupportedReason())
        val auto = ProtocolParser.parseLink("vmess://" +
            java.util.Base64.getEncoder().encodeToString(
                json.replace("xtls", "auto").toByteArray()))!!
        assertNull(auto.unsupportedReason())
    }

    @Test fun exportPreservesUnsupported() {
        val pn = node().copy(extraUnsupported = "节点带 dialer-proxy 链式代理，暂不支持")
        val nc = NodeConfig("1", "t", "example.com:443", pn.toJson(),
            protocol = "vless")
        val exported = nc.exportText()
        val back = ConfigParser.parseMany(exported)
        assertEquals(1, back.size)
        assertNotNull(proxyNodeFromJson(back[0].configText)?.unsupportedReason())
    }

    @Test fun semanticFieldsMappedOrBlocked() {
        val hy = ProtocolParser.parseLink(
            "hysteria2://pw@c.example.com:443?sni=c.example.com" +
                "&mport=20000-30000&hop-interval=30#C")!!
        assertEquals("20000-30000", hy.serverPorts)
        assertEquals(30, hy.hopIntervalSec)
        assertTrue(SingBoxConfig.build(hy, ProxyMode.GLOBAL, emptyList())
            .contains("\"hop_interval\":\"30s\""))
        val clash = ProtocolParser.parseClashYaml("""
            proxies:
              - name: A
                type: anytls
                server: a.example.com
                port: 443
                password: pw
                padding-scheme: xyz
              - name: B
                type: tuic
                server: b.example.com
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                password: pw
                disable-sni: true
              - name: C
                type: vless
                server: c.example.com
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                udp: false
        """.trimIndent())
        assertNotNull(clash[0].unsupportedReason())
        assertTrue(clash[1].disableSni)
        assertNotNull(clash[2].unsupportedReason())
    }

    @Test fun clashRulesSubset() {
        val text = """
            rules:
              - DOMAIN,exact.example.com,DIRECT
              - DOMAIN-SUFFIX,example.org,PROXY
              - DOMAIN-KEYWORD,ads,REJECT
              - IP-CIDR,1.2.3.0/24,DIRECT,no-resolve
              - GEOIP,CN,DIRECT
              - GEOSITE,CN,DIRECT
              - PROCESS-NAME,chrome,DIRECT
              - MATCH,PROXY
        """.trimIndent()
        val r = ClashRuleImport.parse(text)
        assertEquals(6, r.rules.size)
        assertEquals(1, r.unsupported)
        assertEquals("PROXY", r.matchTarget)
        assertEquals(RuleType.GEOIP_CN, r.rules[4].type)
    }

    @Test fun latencyFreshnessAndFallbackFastest() {
        val now = System.currentTimeMillis()
        val stale = NodeConfig("1", "a", "h:1", "", latencyMs = 10, latencyAt = 1)
        val fresh = NodeConfig("2", "b", "h:2", "", latencyMs = 100, latencyAt = now)
        assertEquals("2", SpeedMath.fastest(listOf(stale, fresh))?.id)
        val g = PolicyGroup("g", GroupType.FALLBACK, listOf("a", "b"))
        assertEquals("2", g.resolve(listOf(stale, fresh), null)?.id)
        // 同名节点 name@endpoint 区分
        val dup1 = NodeConfig("3", "dup", "h1:443", "")
        val dup2 = NodeConfig("4", "dup", "h2:443", "")
        val g2 = PolicyGroup("g2", GroupType.SELECT, listOf("dup@h2:443"))
        assertEquals(listOf("4"), g2.members(listOf(dup1, dup2)).map { it.id })
        val g3 = PolicyGroup("g3", GroupType.SELECT, listOf("dup"))
        assertEquals(2, g3.members(listOf(dup1, dup2)).size)
        // 节点名本身含 @ 时精确名优先，不被 name@endpoint 拆坏
        val atNode = NodeConfig("5", "a@b", "h3:443", "")
        val g4 = PolicyGroup("g4", GroupType.SELECT, listOf("a@b"))
        assertEquals(listOf("5"), g4.members(listOf(atNode, dup1)).map { it.id })
    }

    @Test fun subUserinfoAndRedactAndVersion() {
        val info = SubUserinfo.parse(
            "upload=1073741824; download=1073741824; total=10737418240; expire=4102444800")!!
        assertTrue(info.label(1700000000).contains("2.00 GB"))
        assertTrue(info.label(1700000000).contains("天后到期"))
        val redacted = LogRedact.redact("dial 8.8.8.8 example.com 192.168.1.1")
        assertFalse(redacted.contains("8.8.8.8"))
        assertFalse(redacted.contains("example.com"))
        assertTrue(redacted.contains("192.168.1.1"))
        assertEquals("QingFengVPN/" + AppVersion.NAME, AppVersion.UA)
    }

    @Test fun pinColonAndDohLiteral() {
        val hex = (0 until 32).joinToString(":") { "%02X".format(it) }
        assertNotNull(DnsValidate.normalizePinSha256(hex))
        assertNull(DnsValidate.validateDoh("https://1.1.1.1/dns-query"))
        assertNull(DnsValidate.validateDoh("https://[2606:4700:4700::1111]/dns-query"))
        assertNotNull(DnsValidate.validateDoh("https://1.1.1.1/dns-query#x"))
        assertNull(DnsValidate.validateDot("[2606:4700:4700::1111]:853"))
        val cfg = SingBoxConfig.build(node(), ProxyMode.GLOBAL, emptyList(),
            DnsOptions(doh = "https://[2606:4700:4700::1111]:8443/dns-query"))
        assertTrue(cfg.contains("2606:4700:4700::1111"))
        assertTrue(cfg.contains("\"server_port\":8443"))
    }

    @Test fun wsEdAndGrpcSlashAndPacketEncoding() {
        val ws = ProtocolParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555@a.example.com:443" +
                "?security=tls&type=ws&path=/ws%3Fed%3D2048&packet-encoding=xudp#W")!!
        assertEquals(2048, ws.wsEarlyData)
        assertEquals("xudp", ws.packetEncoding)
        val cfg = SingBoxConfig.build(ws, ProxyMode.GLOBAL, emptyList())
        assertTrue(cfg.contains("\"max_early_data\":2048"))
        assertTrue(cfg.contains("\"packet_encoding\":\"xudp\""))
        val grpc = ProtocolParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555@a.example.com:443" +
                "?security=tls&type=grpc&serviceName=/svc#G")!!
        assertEquals("svc", grpc.path)
    }

    @Test fun includedAppsWg() {
        val cfg = """
            [Interface]
            PrivateKey = x
            [Peer]
            Endpoint = a.example.com:51820
            AllowedIPs = 0.0.0.0/0
            ExcludedApplications = com.old.app
        """.trimIndent()
        val out = RuleEngine.applyToConfig(cfg, ProxyMode.GLOBAL, true, false,
            null, emptySet(), includedApps = setOf("com.example.app"))
        assertTrue(out.contains("IncludedApplications = com.example.app"))
        assertFalse(out.contains("ExcludedApplications"))
    }

    @Test fun coreStateStartingNotStopped() {
        val st = CoreState.State(false, null, System.currentTimeMillis(),
            step = "starting", session = "s")
        assertTrue(st.isStarting)
        assertFalse(st.isStopped)
        val stopped = CoreState.State(false, null, 0, step = "已停止")
        assertTrue(stopped.isStopped)
    }
}
