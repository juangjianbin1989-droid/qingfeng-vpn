package com.jianbin.vpn
import org.junit.Assert.*
import org.junit.Test
/** v3.5 热切换+延迟常显：延迟持久化字段与过期判定（显示层保留ms标过期） */
class V35Test {
    private fun node(ms: Long, at: Long) = NodeConfig("1","n","h:443","c",
        latencyMs = ms, latencyAt = at)
    @Test fun freshLatencyWithin10Min() {
        val now = 1_000_000_000L
        assertEquals(88L, SpeedMath.freshLatency(node(88, now - 60_000), now))
    }
    @Test fun staleLatencyKeptButNotFresh() {
        val now = 1_000_000_000L
        val n = node(88, now - 3_600_000)
        assertEquals(-1L, SpeedMath.freshLatency(n, now)) // 过期不参与优选
        assertEquals(88L, n.latencyMs) // 数值保留显示标过期，不丢
    }
    @Test fun untestedIsMinusOne() {
        assertEquals(-1L, SpeedMath.freshLatency(node(-1, 0)))
    }
    @Test fun fastestIgnoresStale() {
        val now = System.currentTimeMillis()
        val stale = node(10, now - 3_600_000)
        val fresh = node(200, now).copy(id = "2")
        assertEquals("2", SpeedMath.fastest(listOf(stale, fresh))?.id)
    }
}
// v3.5 策略模式+四种选择方式