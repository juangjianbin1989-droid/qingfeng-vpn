package com.jianbin.vpn

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

/** v2.9 残留13项修复回归 */
class V29FixTest {
    private val uuid = "123e4567-e89b-12d3-a456-426614174000"
    private val pbk = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 7 })

    @Test fun securityCaseNormalizedNotPlaintext() {
        val n = ProtocolParser.parseLink(
            "vless://$uuid@a.com:443?Security=TLS&Type=WS&Host=cdn.com&Path=/ws&FP=Chrome#A")!!
        assertEquals("tls", n.security); assertEquals("ws", n.network)
        assertEquals("chrome", n.fingerprint)
        assertNull(n.unsupportedReason())
        val cfg = SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList())
        assertTrue(cfg.contains("\"tls\""))
        val r = ProtocolParser.parseLink(
            "VLESS://$uuid@a.com:443?security=Reality&sni=www.microsoft.com&pbk=$pbk&sid=ab&fp=Chrome#R")!!
        assertEquals("reality", r.security); assertNull(r.unsupportedReason())
        assertTrue(SingBoxConfig.build(r, ProxyMode.GLOBAL, emptyList()).contains("reality"))
    }

    @Test fun securityBogusRejected() {
        assertNotNull(ProxyNode("vless", "N", "a.com", 443, uuid = uuid,
            security = "tls2").unsupportedReason())
        assertNotNull(ProxyNode("trojan", "N", "a.com", 443, password = "pw",
            security = "none").unsupportedReason())
        assertNotNull(ProxyNode("shadowsocks", "N", "a.com", 8388, password = "pw",
            method = "aes-256-gcm", security = "tls").unsupportedReason())
    }

    @Test fun fingerprintNoneUnsafeNoUtls() {
        for (fp in listOf("none", "unsafe", "NONE", "")) {
            val n = ProxyNode("vless", "N", "a.com", 443, uuid = uuid,
                security = "tls", fingerprint = fp)
            val tls = JSONObject(SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList()))
                .getJSONArray("outbounds").getJSONObject(0).getJSONObject("tls")
            assertFalse("fp=$fp", tls.has("utls"))
        }
        val chrome = ProxyNode("vless", "N", "a.com", 443, uuid = uuid,
            security = "tls", fingerprint = "Chrome")
        val tls = JSONObject(SingBoxConfig.build(chrome, ProxyMode.GLOBAL, emptyList()))
            .getJSONArray("outbounds").getJSONObject(0).getJSONObject("tls")
        assertEquals("chrome", tls.getJSONObject("utls").getString("fingerprint"))
    }

    @Test fun realityEmptyFingerprintRejected() {
        for (fp in listOf("", "none", "unsafe")) {
            assertNotNull(ProxyNode("vless", "N", "a.com", 443, uuid = uuid,
                security = "reality", publicKey = pbk, shortId = "ab",
                fingerprint = fp).unsupportedReason())
        }
        assertNotNull(ProxyNode("vless", "N", "a.com", 443, uuid = uuid,
            security = "reality", publicKey = "short", fingerprint = "chrome").unsupportedReason())
        assertNotNull(ProxyNode("vless", "N", "a.com", 443, uuid = uuid,
            security = "reality", publicKey = pbk, shortId = "xyz",
            fingerprint = "chrome").unsupportedReason())
    }

    @Test fun directModeDnsGoesDirect() {
        val n = ProxyNode("vless", "N", "a.com", 443, uuid = uuid, security = "tls")
        val dns = JSONObject(SingBoxConfig.build(n, ProxyMode.DIRECT, emptyList()))
            .getJSONObject("dns")
        assertEquals("dns-direct", dns.getString("final"))
        for (i in 0 until dns.getJSONArray("servers").length()) {
            val srv = dns.getJSONArray("servers").getJSONObject(i)
            assertFalse(srv.optString("detour") == "proxy")
        }
        val dohDns = JSONObject(SingBoxConfig.build(n, ProxyMode.DIRECT, emptyList(),
            DnsOptions(doh = "https://cloudflare-dns.com/dns-query"))).getJSONObject("dns")
        for (i in 0 until dohDns.getJSONArray("servers").length()) {
            assertFalse(dohDns.getJSONArray("servers").getJSONObject(i)
                .optString("detour") == "proxy")
        }
        val globalDns = JSONObject(SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList()))
            .getJSONObject("dns")
        assertEquals("dns-remote", globalDns.getString("final"))
    }

    @Test fun clashSsPluginEncryptionPin() {
        val yaml = """
            proxies:
              - name: S1
                type: ss
                server: s.example.com
                port: 8388
                cipher: aes-256-gcm
                password: pw
                plugin: obfs
                plugin-opts:
                  mode: http
                  host: cdn.example.com
              - {name: V1, type: vless, server: v.example.com, port: 443, uuid: $uuid, tls: true, encryption: mlkem768x25519plus.native}
              - {name: V2, type: vless, server: v2.example.com, port: 443, uuid: $uuid, tls: true, fingerprint: ${"ab".repeat(32)}}
        """.trimIndent()
        val nodes = ProtocolParser.parseClashYaml(yaml)
        assertEquals(3, nodes.size)
        assertTrue(nodes[0].plugin.isNotBlank())
        assertNotNull(nodes[0].unsupportedReason())
        // plugin-opts 的 host 不能污染顶层 host
        assertEquals("", nodes[0].host)
        assertNotNull(nodes[1].unsupportedReason())
        assertTrue(nodes[1].unsupportedReason()!!.contains("encryption"))
        // pinSHA256（Clash fingerprint 字段，十六进制）支持并生成 certificate pin
        assertNull(nodes[2].unsupportedReason())
        val tls = JSONObject(SingBoxConfig.build(nodes[2], ProxyMode.GLOBAL, emptyList()))
            .getJSONArray("outbounds").getJSONObject(0).getJSONObject("tls")
        assertTrue(tls.has("certificate_public_key_sha256"))
    }

    @Test fun linkEncryptionAndPin() {
        val pin = Base64.getEncoder().encodeToString(ByteArray(32) { 3 })
        val n = ProtocolParser.parseLink(
            "vless://$uuid@a.com:443?security=tls&pinSHA256=${java.net.URLEncoder.encode(pin, "UTF-8")}#A")!!
        assertNull(n.unsupportedReason())
        assertTrue(SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList())
            .contains("certificate_public_key_sha256"))
        val bad = ProtocolParser.parseLink(
            "vless://$uuid@a.com:443?security=tls&pinSHA256=not-a-pin#A")!!
        assertNotNull(bad.unsupportedReason())
        val enc = ProtocolParser.parseLink(
            "vless://$uuid@a.com:443?security=tls&encryption=mlkem#A")!!
        assertNotNull(enc.unsupportedReason())
    }

    @Test fun dirtyNodesIntercepted15() {
        val cases = listOf(
            ProxyNode("ssr", "N", "a.com", 1080), // v3.9: socks已支持(Q-01)，改用ssr占位
            ProxyNode("vless", "N", "127.0.0.1", 443, uuid = uuid),
            ProxyNode("vless", "N", "a.com", 443, uuid = "00000000-0000-0000-0000-000000000000"),
            ProxyNode("tuic", "N", "a.com", 443, uuid = uuid, password = ""),
            ProxyNode("vless", "N", "a.com", 443, uuid = uuid, network = "ws",
                security = "tls", path = "no-slash"),
            ProxyNode("vless", "N", "a.com", 443, uuid = uuid, security = "tls",
                sni = "bad host!"),
            ProxyNode("vless", "N", "a.com", 443, uuid = uuid, security = "tls",
                alpn = "h2, bad alpn!"),
            ProxyNode("vmess", "N", "a.com", 443, uuid = uuid, alterId = -1),
            ProxyNode("hysteria2", "N", "a.com", 443, password = "pw",
                obfs = "salamander", obfsPassword = ""),
            ProxyNode("hysteria2", "N", "a.com", 443, password = "pw", upMbps = -5),
            ProxyNode("hysteria2", "N", "a.com", 443, password = "pw",
                serverPorts = "30000-20000"),
            ProxyNode("hysteria2", "N", "a.com", 443, password = "pw",
                serverPorts = "99999"),
            ProxyNode("tuic", "N", "a.com", 443, uuid = uuid, password = "pw",
                udpRelayMode = "bogus"),
            ProxyNode("vless", "N", "a.com", 443, uuid = uuid, security = "reality",
                publicKey = pbk, fingerprint = "chrome", insecure = true),
            ProxyNode("vless", "N", "bad host", 443, uuid = uuid),
            ProxyNode("anytls", "N", "a.com", 443, password = "pw", security = "reality"),
            ProxyNode("vless", "N", "a.com", 443, uuid = uuid, encryption = "mlkem"),
            ProxyNode("shadowsocks", "N", "a.com", 8388, password = "pw",
                method = "aes-256-gcm", plugin = "obfs-local")
        )
        cases.forEachIndexed { i, n ->
            assertNotNull("case $i ${n.protocol}", n.unsupportedReason())
        }
        assertTrue(cases.size >= 15)
    }

    @Test fun dnsInputValidation() {
        assertNull(DnsValidate.validatePlainDnsList("1.1.1.1, 8.8.8.8"))
        assertNull(DnsValidate.validatePlainDnsList("2606:4700:4700::1111"))
        assertNotNull(DnsValidate.validatePlainDnsList("dns.example.com"))
        assertNotNull(DnsValidate.validatePlainDnsList("1.1.1.1, evil.com"))
        assertNotNull(DnsValidate.validatePlainDnsList("0.0.0.0"))
        assertNotNull(DnsValidate.validatePlainDnsList("010.0.0.1"))
        assertNotNull(DnsValidate.validatePlainDnsList(""))
        assertNull(DnsValidate.validateDoh("https://cloudflare-dns.com/dns-query"))
        assertNull(DnsValidate.validateDoh(""))
        assertNotNull(DnsValidate.validateDoh("http://cloudflare-dns.com/dns-query"))
        assertNotNull(DnsValidate.validateDoh("https://"))
        assertNotNull(DnsValidate.validateDoh("https://user:pass@dns.example.com/dns-query"))
        assertNotNull(DnsValidate.validateDoh("https://dns.example.com:99999/dns-query"))
        assertNull(DnsValidate.validateDot("one.one.one.one"))
        assertNull(DnsValidate.validateDot("one.one.one.one:853"))
        assertNotNull(DnsValidate.validateDot("one.one.one.one:99999"))
        assertNotNull(DnsValidate.validateDot("bad host"))
        assertNotNull(DnsValidate.validateDot("https://dns.example.com"))
        assertNull(DnsValidate.validateHostsEntry("nas.local", "192.168.1.10"))
        assertNull(DnsValidate.validateHostsEntry("nas.local", "fd00::1"))
        assertNotNull(DnsValidate.validateHostsEntry("bad host", "192.168.1.10"))
        assertNotNull(DnsValidate.validateHostsEntry("nas.local", "999.1.1.1"))
        // 配置生成期同样拦截
        val n = ProxyNode("vless", "N", "a.com", 443, uuid = uuid, security = "tls")
        try {
            SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList(),
                DnsOptions(plainDns = "1.1.1.1, evil.com"))
            fail("dirty plain dns should be rejected")
        } catch (e: IllegalArgumentException) { /* expected */ }
        try {
            SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList(),
                DnsOptions(doh = "https://"))
            fail("dirty doh should be rejected")
        } catch (e: IllegalArgumentException) { /* expected */ }
    }

    @Test fun backupRulesValidate() {
        val good = ProxyRule(RuleType.DOMAIN_SUFFIX, "example.com", RuleAction.DIRECT)
        val text = "#QINGFENG-RULES " + Base64.getEncoder().encodeToString(
            listOf(good.serialize(),
                "DOMAIN_SUFFIX|bad host|DIRECT|",
                "IP_CIDR|999.0.0.0/24|DIRECT|",
                "DOMAIN_SUFFIX|*.youtube.com|PROXY|延迟优选",
                "BOGUS|x.com|DIRECT|",
                "IP_CIDR|2001:db8::/32|DIRECT|"
            ).joinToString("\n").toByteArray())
        val (rules, _) = ConfigParser.parseBackupMeta(text)
        // good + *.youtube.com(归一) + IPv6 CIDR = 3；脏规则全部过滤
        assertEquals(3, rules.size)
        assertTrue(rules.any { it.value == "youtube.com" })
        assertTrue(rules.any { it.value == "2001:db8::/32" })
        // 规则序列化转义往返（组名含 |）
        val r2 = ProxyRule(RuleType.DOMAIN_KEYWORD, "video", RuleAction.PROXY, "组|A")
        assertEquals(r2, ProxyRule.parse(r2.serialize()))
    }

    @Test fun backupGroupsValidateAndEscape() {
        val groups = listOf(
            PolicyGroup("日本,优选|A", GroupType.URL_TEST, listOf("节点,一", "节点|二")),
            PolicyGroup("坏组", GroupType.SELECT, listOf("A"), "javascript:alert(1)")
        )
        val back = PolicyGroups.parse(PolicyGroups.serialize(groups))
        assertEquals(2, back.size)
        assertEquals("日本,优选|A", back[0].name)
        assertEquals(listOf("节点,一", "节点|二"), back[0].memberNames)
        assertTrue(back[1].testUrl.startsWith("https://"))
    }

    @Test fun clashGenericNestedAndUnsupportedType() {
        val yaml = """
            proxies:
              - type: ssr
                name: OldSSR
                server: s.example.com
                port: 8388
                password: pw
              - name: T1
                type: trojan
                server: t.example.com
                port: 443
                password: pw
                tls: false
              - {name: "带,逗号", type: vless, server: v.example.com, port: 443, uuid: $uuid, tls: True, network: WS, ws-opts: {path: /ws, headers: {Host: cdn.example.com}}}
        """.trimIndent()
        val nodes = ProtocolParser.parseClashYaml(yaml)
        assertEquals(3, nodes.size)
        assertNotNull(nodes[0].unsupportedReason()) // ssr 占位拦截不静默丢
        assertNotNull(nodes[1].unsupportedReason()) // trojan tls:false
        assertEquals("带,逗号", nodes[2].name)
        assertEquals("tls", nodes[2].security)
        assertEquals("ws", nodes[2].network)
        assertEquals("cdn.example.com", nodes[2].host)
        assertNull(nodes[2].unsupportedReason())
    }

    @Test fun ssPlainUserInfoAndPluginBackup() {
        val n = ProtocolParser.parseLink("ss://aes-256-gcm:pw123@a.com:8388#S")!!
        assertEquals("aes-256-gcm", n.method); assertEquals("pw123", n.password)
        val withPlugin = ProxyNode("shadowsocks", "S", "a.com", 8388,
            password = "pw", method = "aes-256-gcm", plugin = "obfs-local;obfs=http")
        val back = ProtocolParser.parseLink(withPlugin.toLink())!!
        assertTrue(back.plugin.contains("obfs"))
        assertNotNull(back.unsupportedReason())
    }

    @Test fun vmessRealityBackupRoundtrip() {
        val n = ProxyNode("vmess", "V", "a.com", 443, uuid = uuid, security = "reality",
            publicKey = pbk, shortId = "ab", fingerprint = "firefox", network = "tcp")
        val back = ProtocolParser.parseLink(n.toLink())!!
        assertEquals("reality", back.security)
        assertEquals(pbk, back.publicKey)
        assertEquals("firefox", back.fingerprint)
    }

    @Test fun ruleDecideIpv6() {
        val rules = listOf(ProxyRule(RuleType.IP_CIDR, "2001:db8::/32", RuleAction.DIRECT))
        assertEquals(RuleAction.DIRECT,
            RuleEngine.decide("2001:db8::1", rules).first)
        assertEquals(RuleAction.PROXY,
            RuleEngine.decide("2001:4860:4860::8888", rules).first)
        assertEquals(RuleAction.DIRECT, RuleEngine.decide("::1", emptyList()).first)
        assertNull(ProxyRule.validate(RuleType.IP_CIDR, "2001:db8::/32"))
        assertNotNull(ProxyRule.validate(RuleType.IP_CIDR, "2001:db8::/129"))
    }

    @Test fun wgApplyConfigDnsInjectionBlocked() {
        val cfg = "[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = h:51820\nAllowedIPs = 0.0.0.0/0\n"
        val out = RuleEngine.applyToConfig(cfg, ProxyMode.GLOBAL, lanBypass = false,
            ipv6 = false, dns = "1.1.1.1\n[Peer]\nEndpoint = evil:1",
            excludedApps = setOf("com.example.app", "bad\npkg"))
        assertFalse(out.contains("evil"))
        assertTrue(out.contains("com.example.app"))
        assertFalse(out.contains("bad"))
    }
}
