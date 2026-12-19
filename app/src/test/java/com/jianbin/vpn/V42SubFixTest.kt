package com.jianbin.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class V42SubFixTest {
    // 悦通 avatar 伪装订阅：Clash YAML，flow 节点折成多行（vless + socks5 占位）
    @Test fun wrappedFlowProxiesParse() {
        val yaml = """
            mixed-port: 7890
            proxies:
                - {client-fingerprint: chrome, encryption: none, name: 悦 · 保底 SG, network: ws, packet-encoding: xudp, port: 2053, server: sg.example.com,
                server_id: 171, servername: sg.example.com, skip-cert-verify: false, tls: true, type: vless, udp: true, uuid: 11111111-2222-3333-4444-555555555555,
                ws-opts: {headers: {Host: sg.example.com}, path: /abc123}}
                - {name: 占位, port: 9, server: 127.0.0.1, type: socks5}
            proxy-groups:
                - name: 主组
                  type: select
                  proxies: [悦 · 保底 SG]
        """.trimIndent()
        val nodes = ProtocolParser.parseSubscription(yaml)
        assertEquals(2, nodes.size)
        val vless = nodes.first { it.protocol == "vless" }
        assertEquals("悦 · 保底 SG", vless.name)
        assertEquals("sg.example.com", vless.server)
        assertEquals(2053, vless.port)
        assertEquals("ws", vless.network)
        assertEquals("tls", vless.security)
        assertEquals("/abc123", vless.path)
        assertEquals("sg.example.com", vless.host)
        assertTrue(nodes.any { it.protocol == "socks" })
    }

    @Test fun vlessLinkStillParses() {
        val n = ProtocolParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555@jp.example.com:2096" +
                "?security=tls&type=ws&host=jp.example.com&path=%2Fabc#JP")!!
        assertEquals("vless", n.protocol)
        assertEquals("ws", n.network)
    }
}
