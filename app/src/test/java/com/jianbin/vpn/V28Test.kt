package com.jianbin.vpn

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** v2.8 深度检查修复回归 */
class V28Test {
    private val uuid = "123e4567-e89b-12d3-a456-426614174000"

    @Test fun backupLinkKeepsWsHost() {
        // 旧版 toLink 的 host 变量被服务器地址遮蔽，WS Host 备份恢复后变错
        val n = ProxyNode("vless", "N", "1.2.3.4", 443, uuid = uuid, network = "ws",
            security = "tls", sni = "sni.example.com", host = "cdn.example.com", path = "/ws")
        val back = ProtocolParser.parseLink(n.toLink())!!
        assertEquals("cdn.example.com", back.host)
        assertEquals("1.2.3.4", back.server)
    }

    @Test fun validationRejectsDirtyNodes() {
        assertNotNull(ProxyNode("vless", "N", "a.com", 443, uuid = "bad").unsupportedReason())
        assertNotNull(ProxyNode("vless", "N", "a.com", 0, uuid = uuid).unsupportedReason())
        assertNotNull(ProxyNode("vless", "N", "a.com", 443, uuid = uuid,
            network = "quic").unsupportedReason())
        assertNotNull(ProxyNode("vless", "N", "a.com", 443, uuid = uuid,
            network = "domainsocket").unsupportedReason())
        assertNotNull(ProxyNode("vless", "N", "a.com", 443, uuid = uuid,
            network = "ws", security = "tls", flow = "xtls-rprx-vision").unsupportedReason())
        assertNotNull(ProxyNode("shadowsocks", "N", "a.com", 8388,
            password = "pw", method = "rc4-md5").unsupportedReason())
        assertNotNull(ProxyNode("tuic", "N", "a.com", 443, uuid = "",
            password = "pw").unsupportedReason())
        assertNull(ProxyNode("vless", "N", "a.com", 443, uuid = uuid,
            network = "ws", security = "tls").unsupportedReason())
    }

    @Test fun ssPluginDetected() {
        val ui = java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString("aes-256-gcm:pw".toByteArray())
        val n = ProtocolParser.parseLink("ss://$ui@a.com:8388?plugin=obfs-local%3Bobfs%3Dhttp#N")!!
        assertTrue(n.plugin.contains("obfs"))
        assertNotNull(n.unsupportedReason())
    }

    @Test fun directModeFinalDirectAndMixedInbound() {
        val n = ProxyNode("vless", "N", "a.com", 443, uuid = uuid, security = "tls")
        // v3.4: mixed 入口需凭据才生成
        val cfg = JSONObject(SingBoxConfig.build(n, ProxyMode.DIRECT, emptyList(),
            mixedUser = "u", mixedPassword = "p"))
        assertEquals("direct", cfg.getJSONObject("route").getString("final"))
        val inbounds = cfg.getJSONArray("inbounds")
        assertEquals(2, inbounds.length())
        assertEquals("mixed", inbounds.getJSONObject(1).getString("type"))
        assertEquals("127.0.0.1", inbounds.getJSONObject(1).getString("listen"))
    }

    @Test fun rejectBeatsGroupAndIpv6Cidr() {
        val n = ProxyNode("vless", "N", "a.com", 443, uuid = uuid, security = "tls")
        val g = ProxyNode("trojan", "G", "b.com", 443, password = "pw")
        val rules = listOf(
            ProxyRule(RuleType.DOMAIN_SUFFIX, "example.com", RuleAction.REJECT, "组1"),
            ProxyRule(RuleType.IP_CIDR, "2001:db8::1", RuleAction.DIRECT))
        val cfg = JSONObject(SingBoxConfig.build(n, ProxyMode.RULE, rules,
            groupOutbounds = mapOf("组1" to g), ruleSetDir = "/tmp"))
        val rr = cfg.getJSONObject("route").getJSONArray("rules")
        var rejectSeen = false; var v6Seen = false
        for (i in 0 until rr.length()) {
            val r = rr.getJSONObject(i)
            if (r.optString("action") == "reject") rejectSeen = true
            if (r.has("ip_cidr") && r.getJSONArray("ip_cidr").getString(0) == "2001:db8::1/128") v6Seen = true
        }
        assertTrue(rejectSeen); assertTrue(v6Seen)
    }

    @Test fun hy2SinglePortRangeAndDohPort() {
        val n = ProxyNode("hysteria2", "N", "a.com", 443, password = "pw",
            serverPorts = "20000,30000-31000")
        val cfg = JSONObject(SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList(),
            DnsOptions(doh = "https://dns.example.com:8443/dns-query")))
        val ports = cfg.getJSONArray("outbounds").getJSONObject(0).getJSONArray("server_ports")
        assertEquals("20000:20000", ports.getString(0))
        assertEquals("30000:31000", ports.getString(1))
        val dnsServers = cfg.getJSONObject("dns").getJSONArray("servers")
        val remote = (0 until dnsServers.length()).map { dnsServers.getJSONObject(it) }
            .first { it.getString("tag") == "dns-remote" }
        assertEquals("dns.example.com", remote.getString("server"))
        assertEquals(8443, remote.getInt("server_port"))
        assertEquals("dns.example.com",
            remote.getJSONObject("tls").getString("server_name"))
    }

    @Test fun plainDnsDomainRejected() {
        val n = ProxyNode("vless", "N", "a.com", 443, uuid = uuid, security = "tls")
        try {
            SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList(),
                DnsOptions(plainDns = "dns.example.com"))
            fail("plain DNS domain should be rejected")
        } catch (e: IllegalArgumentException) { /* expected */ }
    }

    @Test fun vmessRealityKeepsTls() {
        val n = ProxyNode("vmess", "N", "a.com", 443, uuid = uuid,
            security = "reality", publicKey = "x".repeat(43), shortId = "ab")
        val cfg = JSONObject(SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList()))
        val tls = cfg.getJSONArray("outbounds").getJSONObject(0).getJSONObject("tls")
        assertTrue(tls.getJSONObject("reality").getBoolean("enabled"))
    }
}
