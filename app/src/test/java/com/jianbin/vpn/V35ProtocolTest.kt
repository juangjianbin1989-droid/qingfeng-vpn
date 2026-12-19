package com.jianbin.vpn
class V35ProtocolTest {
    @org.junit.Test fun allProtocolsParse() {
        val links = listOf(
            "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls&sni=a.example.com#VLESS",
            "trojan://pw@b.example.com:443?sni=b.example.com#Trojan",
            "ss://YWVzLTI1Ni1nY206cHc=@c.example.com:8388#SS",
            "hysteria2://pw@d.example.com:443?sni=d.example.com#HY2",
            "tuic://11111111-2222-3333-4444-555555555555:pw@e.example.com:443?sni=e.example.com#TUIC",
            "anytls://pw@f.example.com:443?sni=f.example.com#AnyTLS",
            "socks5://user:pw@g.example.com:1080#SOCKS5",
            "http://user:pw@h.example.com:8080#HTTP")
        val parsed = links.map { ProtocolParser.parseLink(it) }
        org.junit.Assert.assertTrue("未解析: " + links.filterIndexed { i, _ -> parsed[i] == null },
            parsed.all { it != null })
        val vmess = "vmess://" + java.util.Base64.getEncoder().encodeToString(
            """{"v":"2","ps":"VMess","add":"i.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"tcp","tls":"tls"}""".toByteArray())
        org.junit.Assert.assertNotNull(ProtocolParser.parseLink(vmess))
    }
}