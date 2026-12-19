package com.jianbin.vpn

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class V41Test {
    @Test fun shadowTlsLinkParse() {
        val n = ProtocolParser.parseLink(
            "shadowtls://stpass@example.com:443?sni=www.microsoft.com&version=3" +
                "&ss-method=aes-128-gcm&ss-password=sspass#ST1")!!
        assertEquals("shadowtls", n.protocol)
        assertEquals("stpass", n.password)
        assertEquals("sspass", n.detourPassword)
        assertEquals("aes-128-gcm", n.method)
        assertNull(n.unsupportedReason())
        val back = ProtocolParser.parseLink(n.toLink())!!
        assertEquals("sspass", back.detourPassword)
        val json = proxyNodeFromJson(n.toJson())!!
        assertEquals(3, json.shadowVersion)
    }
    @Test fun shadowTlsClashPlugin() {
        val yaml = """
            proxies:
              - name: ST2
                type: ss
                server: example.com
                port: 443
                cipher: aes-128-gcm
                password: sspass
                plugin: shadow-tls
                plugin-opts:
                  host: www.microsoft.com
                  password: stpass
                  version: 3
        """.trimIndent()
        val n = ProtocolParser.parseClashYaml(yaml).first()
        assertEquals("shadowtls", n.protocol)
        assertEquals("stpass", n.password)
        assertEquals("sspass", n.detourPassword)
        assertEquals("www.microsoft.com", n.sni)
        assertNull(n.unsupportedReason())
    }
    @Test fun shadowTlsConfigDetour() {
        val n = ProtocolParser.parseLink(
            "shadowtls://stpass@example.com:443?sni=www.microsoft.com" +
                "&ss-method=aes-128-gcm&ss-password=sspass#ST1")!!
        val cfg = JSONObject(SingBoxConfig.build(n, ProxyMode.RULE, emptyList(),
            mixedUser = "u", mixedPassword = "p"))
        val outs = cfg.getJSONArray("outbounds")
        assertEquals("shadowtls", outs.getJSONObject(0).getString("type"))
        assertEquals("proxy-ss", outs.getJSONObject(1).getString("tag"))
        assertEquals("proxy", outs.getJSONObject(1).getString("detour"))
        assertEquals("proxy-ss", cfg.getJSONObject("route").getString("final"))
    }
    @Test fun wgEndpointConfig() {
        val wg = """
            [Interface]
            PrivateKey = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=
            Address = 10.0.0.2/32
            [Peer]
            PublicKey = bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=
            Endpoint = example.com:51820
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 25
        """.trimIndent()
        val ep = SingBoxConfig.wgEndpoint(wg)!!
        assertEquals("wireguard", ep.getString("type"))
        assertEquals("proxy", ep.getString("tag"))
        val dummy = ProxyNode("wireguard", "WG", "example.com", 51820)
        val cfg = JSONObject(SingBoxConfig.build(dummy, ProxyMode.RULE,
            listOf(ProxyRule(RuleType.DOMAIN_SUFFIX, "example.org", RuleAction.REJECT)),
            mixedUser = "u", mixedPassword = "p", wgConfigText = wg))
        assertTrue(cfg.has("endpoints"))
        val rules = cfg.getJSONObject("route").getJSONArray("rules").toString()
        assertTrue(rules.contains("reject"))
        assertEquals("proxy", cfg.getJSONObject("route").getString("final"))
    }
    @Test fun lanShareAndAdBlock() {
        val n = ProtocolParser.parseLink("trojan://pw@example.com:443?sni=example.com#T")!!
        val cfg = JSONObject(SingBoxConfig.build(n, ProxyMode.RULE, emptyList(),
            mixedUser = "u", mixedPassword = "p",
            lanShare = true, lanUser = "nexa", lanPassword = "secret", adBlock = true))
        val inbounds = cfg.getJSONArray("inbounds").toString()
        assertTrue(inbounds.contains("lan-in"))
        assertTrue(inbounds.contains("0.0.0.0"))
        val rules = cfg.getJSONObject("route").getJSONArray("rules").toString()
        assertTrue(rules.contains("doubleclick.net"))
    }
    @Test fun deepLink() {
        assertEquals("https://a.com/sub?token=x",
            V41.parseDeepLink("nexa://install-config?url=https%3A%2F%2Fa.com%2Fsub%3Ftoken%3Dx"))
        assertEquals("https://a.com/sub",
            V41.parseDeepLink("clash://install-config?url=https%3A%2F%2Fa.com%2Fsub"))
        assertNull(V41.parseDeepLink("https://a.com/sub"))
    }
    @Test fun clipboardClassify() {
        assertEquals(V41.ClipKind.SUB_URL, V41.classifyClipboard("https://a.com/sub"))
        assertEquals(V41.ClipKind.NODE_LINK, V41.classifyClipboard("vless://x@y:443"))
        assertEquals(V41.ClipKind.UNKNOWN, V41.classifyClipboard("hello world"))
    }
    @Test fun fastestDebounce() {
        assertFalse(V41.shouldSwitch(100, 90, stableMode = false))
        assertTrue(V41.shouldSwitch(200, 100, stableMode = false))
        assertFalse(V41.shouldSwitch(200, 100, stableMode = true))
        assertTrue(V41.shouldSwitch(-1, 100, stableMode = true))
    }
    @Test fun subErrorAndMask() {
        assertTrue(V41.subErrorHuman("订阅服务器返回 403").contains("过期"))
        assertTrue(V41.subErrorHuman("订阅服务器返回 404").contains("失效"))
        assertEquals("https://a.com/••••••", V41.maskUrl("https://a.com/sub?token=secret"))
    }
    @Test fun expiryWarning() {
        val now = 1_700_000_000L
        val info = SubUserinfo.Info(0, 0, 100, now + 2 * 86400)
        assertNotNull(V41.expiryWarning(info, now))
        val ok = SubUserinfo.Info(0, 0, 100, now + 30 * 86400)
        assertNull(V41.expiryWarning(ok, now))
    }
}
