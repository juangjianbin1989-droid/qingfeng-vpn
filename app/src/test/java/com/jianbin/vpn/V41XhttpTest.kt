package com.jianbin.vpn

import org.junit.Assert.*
import org.junit.Test
import java.net.URLEncoder

class V41XhttpTest {
    private val uuid = "11111111-2222-3333-4444-555555555555"
    private fun enc(v: String) = URLEncoder.encode(v, "UTF-8")

    @Test fun vlessXhttpExtraParsedAndGenerated() {
        val extra = """{"headers":{"X-Test":"1"},"xPaddingBytes":"100-1000","noGRPCHeader":true,"scMaxEachPostBytes":"500000-1000000","xmux":{"maxConcurrency":"8-16","hKeepAlivePeriod":15}}"""
        val n = ProtocolParser.parseLink(
            "vless://$uuid@a.example.com:443?security=tls&type=xhttp&path=/xh&host=h.example.com&mode=packet-up&extra=${enc(extra)}#X")!!
        assertNull(n.unsupportedReason())
        assertTrue(n.xhttpExtra.contains("x_padding_bytes"))
        val cfg = SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList())
        assertTrue(cfg.contains("\"type\":\"xhttp\""))
        assertTrue(cfg.contains("\"x_padding_bytes\":\"100-1000\""))
        assertTrue(cfg.contains("\"no_grpc_header\":true"))
        assertTrue(cfg.contains("\"max_concurrency\":\"8-16\""))
        assertTrue(cfg.contains("\"h_keep_alive_period\":15"))
        assertTrue(cfg.contains("\"X-Test\":\"1\""))
    }

    @Test fun xhttpExtraRoundTripLinkAndJson() {
        val extra = """{"xPaddingBytes":"200-500","xmux":{"maxConnections":4}}"""
        val n = ProtocolParser.parseLink(
            "vless://$uuid@a.example.com:443?security=tls&type=splithttp&path=/xh&extra=${enc(extra)}#X")!!
        assertEquals("xhttp", n.network)
        val back = ProtocolParser.parseLink(n.toLink())!!
        assertEquals(n.xhttpExtra, back.xhttpExtra)
        val restored = proxyNodeFromJson(n.toJson())!!
        assertEquals(n.xhttpExtra, restored.xhttpExtra)
    }

    @Test fun xhttpDownloadSettingsRejected() {
        val extra = """{"downloadSettings":{"address":"b.example.com","port":443}}"""
        val n = ProtocolParser.parseLink(
            "vless://$uuid@a.example.com:443?security=tls&type=xhttp&path=/xh&extra=${enc(extra)}#X")!!
        assertNotNull(n.unsupportedReason())
        assertTrue(n.unsupportedReason()!!.contains("downloadSettings"))
    }

    @Test fun xhttpBadExtraRejected() {
        val n = ProtocolParser.parseLink(
            "vless://$uuid@a.example.com:443?security=tls&type=xhttp&path=/xh&extra=${enc("{\"xPaddingBytes\":\"abc\"}")}#X")!!
        assertNotNull(n.unsupportedReason())
        val unknown = ProtocolParser.parseLink(
            "vless://$uuid@a.example.com:443?security=tls&type=xhttp&path=/xh&extra=${enc("{\"fooBar\":1}")}#X")!!
        assertNotNull(unknown.unsupportedReason())
    }

    @Test fun clashXhttpOpts() {
        val yaml = """
            proxies:
              - name: XH
                type: vless
                server: a.example.com
                port: 443
                uuid: $uuid
                tls: true
                network: xhttp
                xhttp-opts:
                  path: /xh
                  host: h.example.com
                  mode: stream-up
                  x-padding-bytes: 100-1000
                  no-grpc-header: true
                  xmux:
                    max-concurrency: 8
        """.trimIndent()
        val nodes = ProtocolParser.parseSubscription(yaml)
        assertEquals(1, nodes.size)
        val n = nodes[0]
        assertNull(n.unsupportedReason())
        assertTrue(n.xhttpExtra.contains("x_padding_bytes"))
        val cfg = SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList())
        assertTrue(cfg.contains("\"no_grpc_header\":true"))
        assertTrue(cfg.contains("\"max_concurrency\":8"))
    }

    @Test fun trojanXhttp() {
        val n = ProtocolParser.parseLink(
            "trojan://pw@a.example.com:443?type=xhttp&path=/xh&mode=stream-one#T")!!
        assertNull(n.unsupportedReason())
        val cfg = SingBoxConfig.build(n, ProxyMode.GLOBAL, emptyList())
        assertTrue(cfg.contains("\"type\":\"xhttp\""))
        assertTrue(cfg.contains("\"mode\":\"stream-one\""))
    }
}
