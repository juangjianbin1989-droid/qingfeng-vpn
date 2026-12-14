package com.jianbin.vpn
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
class V33Test {
    private fun node() = ProxyNode(name="t", protocol="vless", server="example.com", port=443,
        uuid="11111111-2222-3333-4444-555555555555", security="tls", sni="example.com")
    @Test fun ipv6OffByDefaultFastRejectAndIpv4OnlyDns() {
        val root = JSONObject(SingBoxConfig.build(node(), ProxyMode.RULE, emptyList()))
        assertEquals("ipv4_only", root.getJSONObject("dns").getString("strategy"))
        assertTrue(root.getJSONObject("dns").getBoolean("reverse_mapping"))
        val rules = root.getJSONObject("route").getJSONArray("rules")
        var port53Hijack = false; var v6Reject = false
        for (i in 0 until rules.length()) { val r = rules.getJSONObject(i)
            if (r.optInt("port") == 53 && r.optString("action") == "hijack-dns") port53Hijack = true
            if (r.optInt("ip_version") == 6 && r.optString("action") == "reject") v6Reject = true }
        assertTrue("53端口兜底劫持", port53Hijack)
        assertTrue("IPv6快速拒绝防黑洞挂起", v6Reject)
        // TUN仍双栈抓v6防泄漏
        val addr = root.getJSONArray("inbounds").getJSONObject(0).getJSONArray("address")
        assertEquals(2, addr.length())
        // 直连DNS走TCP
        val servers = root.getJSONObject("dns").getJSONArray("servers")
        for (i in 0 until servers.length()) { val sv = servers.getJSONObject(i)
            if (sv.getString("tag") == "dns-direct") assertEquals("tcp", sv.getString("type")) }
    }
    @Test fun ipv6OnRestoresDualStack() {
        val root = JSONObject(SingBoxConfig.build(node(), ProxyMode.GLOBAL, emptyList(), ipv6 = true))
        assertEquals("prefer_ipv4", root.getJSONObject("dns").getString("strategy"))
        val rules = root.getJSONObject("route").getJSONArray("rules")
        for (i in 0 until rules.length())
            assertFalse(rules.getJSONObject(i).optInt("ip_version") == 6)
    }
}
