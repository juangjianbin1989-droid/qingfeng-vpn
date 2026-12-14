package com.jianbin.vpn

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

/** v2.5 单核心修复回归：全协议 sing-box 配置 + Clash 嵌套解析 */
class V25Test {
    @Test fun vlessWsTlsTransport() {
        val n = ProtocolParser.parseLink(
            "vless://u1@cdn.example.com:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws-path&sni=cdn.example.com&alpn=h2,http/1.1#WS")!!
        val json = SingBoxConfig.build(n, ProxyMode.RULE, emptyList(), ruleSetDir = "/data/rulesets")
        assertTrue(json.contains("\"type\":\"ws\""))
        assertTrue(json.contains("/ws-path"))
        assertTrue(json.contains("\"Host\":\"cdn.example.com\""))
        assertTrue(json.contains("\"domain_resolver\":\"dns-bootstrap\""))
        assertTrue(json.contains("/data/rulesets/geosite-cn.srs"))
        assertTrue(json.contains("\"type\":\"local\""))
    }
    @Test fun vmessGrpcAndTrojanWs() {
        val vmessJson = """{"v":"2","ps":"G","add":"g.example.com","port":"443","id":"uuid-1","aid":"0","net":"grpc","path":"grpc-svc","tls":"tls","sni":"g.example.com"}"""
        val vm = ProtocolParser.parseLink("vmess://" + Base64.getEncoder().encodeToString(vmessJson.toByteArray()))!!
        val j1 = SingBoxConfig.build(vm, ProxyMode.GLOBAL, emptyList())
        assertTrue(j1.contains("\"type\":\"grpc\"")); assertTrue(j1.contains("grpc-svc"))
        val tr = ProtocolParser.parseLink("trojan://pw@t.example.com:443?type=ws&host=t.example.com&path=/tj&sni=t.example.com#T")!!
        val j2 = SingBoxConfig.build(tr, ProxyMode.GLOBAL, emptyList())
        assertTrue(j2.contains("\"type\":\"ws\"")); assertTrue(j2.contains("/tj"))
    }
    @Test fun clashFlowNestedWsReality() {
        val yaml = """
            proxies:
              - {name: A, type: vless, server: a.example.com, port: 443, uuid: u1, network: ws, tls: true, servername: a.example.com, ws-opts: {path: /abc, headers: {Host: a.example.com}}}
              - {name: B, type: vless, server: b.example.com, port: 443, uuid: u2, flow: xtls-rprx-vision, reality-opts: {public-key: PUB, short-id: ab}, client-fingerprint: chrome, servername: www.microsoft.com}
        """.trimIndent()
        val nodes = ProtocolParser.parseClashYaml(yaml)
        assertEquals(2, nodes.size)
        val a = nodes[0]
        assertEquals("ws", a.network); assertEquals("/abc", a.path); assertEquals("a.example.com", a.host)
        val b = nodes[1]
        assertEquals("reality", b.security); assertEquals("PUB", b.publicKey); assertEquals("ab", b.shortId)
    }
    @Test fun clashBlockIndent() {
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
                  path: /xyz
                  headers:
                    Host: c.example.com
              - name: D
                type: ss
                server: d.example.com
                port: 8388
                cipher: aes-256-gcm
                password: pw2
        """.trimIndent()
        val nodes = ProtocolParser.parseClashYaml(yaml)
        assertEquals(2, nodes.size)
        val c = nodes[0]
        assertEquals("/xyz", c.path); assertEquals("c.example.com", c.host)
        val d = nodes[1]
        assertEquals("shadowsocks", d.protocol); assertEquals("aes-256-gcm", d.method)
    }
    @Test fun allProtocolsBuildConfig() {
        val links = listOf(
            "vless://u@a.example.com:443?security=reality&sni=www.microsoft.com&pbk=PUB&sid=ab&flow=xtls-rprx-vision#A",
            "trojan://pw@b.example.com:443?sni=b.example.com#B",
            "hysteria2://pw@c.example.com:443?sni=c.example.com#C",
            "tuic://u:pw@d.example.com:443?sni=d.example.com#D",
            "anytls://pw@e.example.com:8443?sni=e.example.com#E"
        )
        for (link in links) {
            val n = ProtocolParser.parseLink(link)!!
            for (mode in listOf(ProxyMode.RULE, ProxyMode.GLOBAL)) {
                val json = SingBoxConfig.build(n, mode, emptyList())
                assertTrue(json.contains("\"final\":\"proxy\""))
                assertTrue(json.contains("\"hijack-dns\""))
            }
        }
        val ssInfo = Base64.getEncoder().encodeToString("aes-256-gcm:pw".toByteArray())
        val ss = ProtocolParser.parseLink("ss://$ssInfo@f.example.com:8388#F")!!
        assertTrue(SingBoxConfig.build(ss, ProxyMode.RULE, emptyList()).contains("aes-256-gcm"))
    }
}
