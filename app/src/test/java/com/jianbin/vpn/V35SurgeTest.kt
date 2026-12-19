package com.jianbin.vpn
class V35SurgeTest {
    @org.junit.Test fun parseAndRoundTrip() {
        val text = """
            [Proxy]
            HK = ss, hk.example.com, 8388, encrypt-method=aes-256-gcm, password=secret
            US = trojan, us.example.com, 443, password=pw, tls=true, sni=us.example.com
            [Proxy Group]
            Auto = url-test, HK, US
            [Rule]
            DOMAIN-SUFFIX,youtube.com,Auto
            GEOIP,CN,DIRECT
            FINAL,PROXY
        """.trimIndent()
        val p = SurgeConfig.parse(text)
        org.junit.Assert.assertEquals(2, p.nodes.size)
        org.junit.Assert.assertEquals(1, p.groups.size)
        org.junit.Assert.assertEquals(2, p.rules.size)
        org.junit.Assert.assertTrue(p.errors.isEmpty())
        val out = SurgeConfig.export(p.nodes, p.groups, p.rules)
        val p2 = SurgeConfig.parse(out)
        org.junit.Assert.assertEquals(2, p2.nodes.size)
        org.junit.Assert.assertEquals("HK", p2.nodes[0].name)
    }
    @org.junit.Test fun syntaxErrorLine() {
        val p = SurgeConfig.parse("[Proxy]\nBADLINE\nX = ss, h, notaport")
        org.junit.Assert.assertTrue(p.errors.any { it.contains("第2行") })
        org.junit.Assert.assertTrue(p.errors.any { it.contains("第3行") })
    }
    @org.junit.Test fun eventFilter() {
        val e = listOf(
            EventLog.Event(1, EventLog.Level.INFO, "a"),
            EventLog.Event(2, EventLog.Level.ERROR, "连接失败"),
            EventLog.Event(3, EventLog.Level.WARN, "过期"))
        org.junit.Assert.assertEquals(2, EventLog.filter(e, true).size)
        org.junit.Assert.assertEquals(EventLog.Level.ERROR, EventLog.levelOf("连接失败"))
        org.junit.Assert.assertEquals(e[0], EventLog.parse(e[0].serialize()))
    }
}