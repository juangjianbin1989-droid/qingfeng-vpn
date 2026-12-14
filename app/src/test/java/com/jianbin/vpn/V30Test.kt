package com.jianbin.vpn
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
class V30Test {
    private fun node() = ProxyNode(name="t", protocol="vless", server="example.com", port=443,
        uuid="11111111-2222-3333-4444-555555555555", security="tls", sni="example.com")
    @Test fun tunAlignsOfficialAndroidDefaults() {
        for (mode in ProxyMode.values()) {
            val root = JSONObject(SingBoxConfig.build(node(), mode, emptyList()))
            val tun = root.getJSONArray("inbounds").getJSONObject(0)
            assertEquals(9000, tun.getInt("mtu"))
            assertTrue(tun.getBoolean("auto_route"))
            assertTrue("strict_route 必须开，Android DNS劫持靠它", tun.getBoolean("strict_route"))
            assertEquals("hijack", tun.getString("dns_mode"))
            assertEquals("mixed", tun.getString("stack"))
            val rules = root.getJSONObject("route").getJSONArray("rules")
            assertEquals("sniff", rules.getJSONObject(0).getString("action"))
            assertEquals("hijack-dns", rules.getJSONObject(1).getString("action"))
            assertEquals("dns", rules.getJSONObject(1).getString("protocol"))
        }
    }
    @Test fun remoteDnsUsesTcpNotUdpRelay() {
        val root = JSONObject(SingBoxConfig.build(node(), ProxyMode.GLOBAL, emptyList()))
        val servers = root.getJSONObject("dns").getJSONArray("servers")
        var remote: JSONObject? = null
        for (i in 0 until servers.length()) if (servers.getJSONObject(i).getString("tag")=="dns-remote") remote=servers.getJSONObject(i)
        assertEquals("tcp", remote!!.getString("type"))
        assertEquals("proxy", remote.getString("detour"))
    }
}
