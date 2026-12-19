package com.jianbin.vpn
class V35TrafficTest {
    @org.junit.Test fun aggregateTodayByHostDesc() {
        val now = System.currentTimeMillis()
        val e = listOf(
            TrafficEntry(now, "a.com", "智能分流", "WiFi", 100, 10),
            TrafficEntry(now, "a.com", "智能分流", "WiFi", 50, 5),
            TrafficEntry(now, "b.com", "全局代理", "蜂窝", 1000, 0),
            TrafficEntry(now - 40L * 86400000, "old.com", "智能分流", "WiFi", 9999, 0))
        val rows = TrafficStats.aggregate(e, TrafficStats.Period.TODAY,
            TrafficStats.GroupBy.HOST, now)
        org.junit.Assert.assertEquals(2, rows.size)
        org.junit.Assert.assertEquals("b.com", rows[0].key)
        org.junit.Assert.assertEquals(2, rows[1].requests)
        org.junit.Assert.assertEquals(165L, rows[1].total)
        val byPolicy = TrafficStats.aggregate(e, TrafficStats.Period.THIS_MONTH,
            TrafficStats.GroupBy.POLICY, now)
        org.junit.Assert.assertTrue(byPolicy.isNotEmpty())
    }
    @org.junit.Test fun serializeRoundTrip() {
        val e = TrafficEntry(123, "a|b.com", "智能分流", "WiFi", 10, 2)
        org.junit.Assert.assertEquals(e, TrafficEntry.parse(e.serialize()))
        org.junit.Assert.assertNull(TrafficEntry.parse("bad"))
    }
}