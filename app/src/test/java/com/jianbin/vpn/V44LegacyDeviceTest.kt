package com.jianbin.vpn

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 荣耀5X老机兼容：悦通(mihomo)同机可连、Nexa(sing-box)不行时
 *  简化 TUN 参数对齐 mihomo 默认行为 */
class V44LegacyDeviceTest {
    private fun node() = ProtocolParser.parseLink(
        "vless://11111111-2222-3333-4444-555555555555@jp.example.com:443" +
            "?security=tls&type=ws&host=jp.example.com&path=%2Fabc#JP")!!

    private fun tun(json: String): JSONObject {
        val inbounds = JSONObject(json).getJSONArray("inbounds")
        for (i in 0 until inbounds.length()) {
            val o = inbounds.getJSONObject(i)
            if (o.optString("type") == "tun") return o
        }
        throw AssertionError("tun inbound missing")
    }

    @Test fun legacyTunSimplified() {
        val t = tun(SingBoxConfig.build(node(), ProxyMode.RULE, emptyList(),
            legacyDevice = true))
        assertEquals(1400, t.getInt("mtu"))
        assertFalse(t.getBoolean("strict_route"))
        assertFalse(t.getBoolean("endpoint_independent_nat"))
        assertTrue(t.getBoolean("auto_route"))
        assertEquals("gvisor", t.getString("stack"))
    }

    @Test fun normalTunUnchanged() {
        val t = tun(SingBoxConfig.build(node(), ProxyMode.RULE, emptyList()))
        assertEquals(1500, t.getInt("mtu"))
        assertTrue(t.getBoolean("strict_route"))
        assertTrue(t.getBoolean("endpoint_independent_nat"))
    }
}
