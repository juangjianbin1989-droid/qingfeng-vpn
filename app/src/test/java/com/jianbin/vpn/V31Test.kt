package com.jianbin.vpn

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** v3.1 多路审核修复回归 */
class V31Test {
    private fun node() = ProxyNode(name = "t", protocol = "vless", server = "example.com",
        port = 443, uuid = "11111111-2222-3333-4444-555555555555",
        security = "tls", sni = "example.com")

    private fun servers(root: JSONObject): Map<String, JSONObject> {
        val arr = root.getJSONObject("dns").getJSONArray("servers")
        return (0 until arr.length()).associate {
            val o = arr.getJSONObject(it); o.getString("tag") to o }
    }

    @Test fun mixedInboundHasRandomAuth() {
        val root = JSONObject(SingBoxConfig.build(node(), ProxyMode.GLOBAL, emptyList(),
            mixedUser = "qfabc", mixedPassword = "secret123"))
        val mixed = root.getJSONArray("inbounds").getJSONObject(1)
        assertEquals("mixed", mixed.getString("type"))
        val user = mixed.getJSONArray("users").getJSONObject(0)
        assertEquals("qfabc", user.getString("username"))
        assertEquals("secret123", user.getString("password"))
        // 无凭据时不生成 users（旧调用兼容）
        val bare = JSONObject(SingBoxConfig.build(node(), ProxyMode.GLOBAL, emptyList()))
        assertFalse(bare.getJSONArray("inbounds").getJSONObject(1).has("users"))
    }

    @Test fun multiPlainDnsAllEffective() {
        val root = JSONObject(SingBoxConfig.build(node(), ProxyMode.RULE, emptyList(),
            DnsOptions(plainDns = "1.1.1.1, 1.0.0.1")))
        val s = servers(root)
        assertEquals("1.1.1.1", s["dns-direct"]!!.getString("server"))
        assertEquals("1.0.0.1", s["dns-remote"]!!.getString("server"))
        assertEquals("1.0.0.1", s["dns-bootstrap"]!!.getString("server"))
        assertEquals("dns-bootstrap",
            root.getJSONObject("route").getString("default_domain_resolver"))
        assertEquals("dns-bootstrap",
            root.getJSONArray("outbounds").getJSONObject(0).getString("domain_resolver"))
    }

    @Test fun bootstrapDomesticUsesEncryptedDoh() {
        // 默认（阿里）引导解析走加密 DoH IP 字面量，无明文 UDP 泄漏节点域名
        val s = servers(JSONObject(SingBoxConfig.build(node(), ProxyMode.GLOBAL, emptyList())))
        val boot = s["dns-bootstrap"]!!
        assertEquals("https", boot.getString("type"))
        assertEquals("223.5.5.5", boot.getString("server"))
        assertEquals("dns.alidns.com", boot.getJSONObject("tls").getString("server_name"))
        assertFalse(boot.has("detour"))
        assertFalse(boot.has("domain_resolver"))
    }

    @Test fun directRuleGroupDoesNotOverrideAction() {
        val rules = listOf(
            ProxyRule(RuleType.DOMAIN_SUFFIX, "a.example.com", RuleAction.DIRECT, "组1"),
            ProxyRule(RuleType.DOMAIN_SUFFIX, "b.example.com", RuleAction.PROXY, "组1"),
            ProxyRule(RuleType.DOMAIN_SUFFIX, "c.example.com", RuleAction.REJECT, "组1"))
        val groupNode = node().copy(name = "g")
        val root = JSONObject(SingBoxConfig.build(node(), ProxyMode.RULE, rules,
            groupOutbounds = mapOf("组1" to groupNode)))
        val rr = root.getJSONObject("route").getJSONArray("rules")
        val byDomain = (0 until rr.length()).map { rr.getJSONObject(it) }
            .filter { it.has("domain_suffix") }
            .associateBy { it.getJSONArray("domain_suffix").getString(0) }
        assertEquals("direct", byDomain["a.example.com"]!!.getString("outbound"))
        assertEquals("group:组1", byDomain["b.example.com"]!!.getString("outbound"))
        assertEquals("reject", byDomain["c.example.com"]!!.getString("action"))
        // REJECT 域名 DNS 层先拒，不外查
        val dnsRules = root.getJSONObject("dns").getJSONArray("rules")
        val rejectDns = (0 until dnsRules.length()).map { dnsRules.getJSONObject(it) }
            .any { it.optString("action") == "reject" &&
                it.optJSONArray("domain_suffix")?.optString(0) == "c.example.com" }
        assertTrue(rejectDns)
    }

    @Test fun trojanQuicImplicitTlsNotBlocked() {
        val tr = ProxyNode(name = "t", protocol = "trojan", server = "t.example.com",
            port = 443, password = "pw", network = "quic", security = "")
        assertNull(tr.unsupportedReason())
        val vl = node().copy(network = "quic", security = "")
        assertNotNull(vl.unsupportedReason())
    }

    @Test fun alpnHttp11Accepted() {
        assertNull(node().copy(alpn = "h2,http/1.1").unsupportedReason())
        assertNotNull(node().copy(alpn = "http/").unsupportedReason())
        assertNotNull(node().copy(alpn = "/http").unsupportedReason())
    }

    @Test fun ipNodeWithoutSniWarns() {
        val ip = ProxyNode(name = "t", protocol = "trojan", server = "203.0.113.9",
            port = 443, password = "pw")
        assertNotNull(ip.warningReason())
        assertNull(ip.copy(sni = "t.example.com").warningReason())
        assertNull(node().warningReason())
    }

    @Test fun controlTokenValidation() {
        assertTrue(ControlAuth.validToken("abc123", "abc123"))
        assertFalse(ControlAuth.validToken("abc123", "abc124"))
        assertFalse(ControlAuth.validToken("abc123", null))
        assertFalse(ControlAuth.validToken(null, "abc123"))
        assertFalse(ControlAuth.validToken("", ""))
    }

    @Test fun socks5AuthHandshake() {
        // 脚本化服务器响应（流接口验协议字节；真 socket 在 CI/真机同代码路径）
        val serverBytes = byteArrayOf(0x05, 0x02, 0x01, 0x00,
            0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80)
        val out = java.io.ByteArrayOutputStream()
        Socks5.handshake(java.io.ByteArrayInputStream(serverBytes), out,
            "qfuser", "qfpass", "cp.cloudflare.com", 80)
        val sent = out.toByteArray()
        val expected = byteArrayOf(0x05, 0x01, 0x02, 0x01, 6) +
            "qfuser".toByteArray() + byteArrayOf(6) + "qfpass".toByteArray() +
            byteArrayOf(0x05, 0x01, 0x00, 0x03, 17) +
            "cp.cloudflare.com".toByteArray() + byteArrayOf(0, 80)
        assertArrayEquals(expected, sent)
    }

    @Test fun socks5AuthRejected() {
        val serverBytes = byteArrayOf(0x05, 0x02, 0x01, 0x01)
        try {
            Socks5.handshake(java.io.ByteArrayInputStream(serverBytes),
                java.io.ByteArrayOutputStream(), "u", "wrong", "example.com", 443)
            fail("认证失败应抛错")
        } catch (e: java.io.IOException) {
            assertTrue(e.message!!.contains("SOCKS"))
        }
        // 入口未要求认证但我们有凭据 = 配置未生效，必须报错不能裸连
        try {
            Socks5.handshake(java.io.ByteArrayInputStream(byteArrayOf(0x05, 0x00)),
                java.io.ByteArrayOutputStream(), "u", "p", "example.com", 443)
            fail("未要求认证应抛错")
        } catch (e: java.io.IOException) {
            assertTrue(e.message!!.contains("SOCKS"))
        }
    }
}
