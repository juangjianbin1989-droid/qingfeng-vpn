package com.jianbin.vpn

import org.junit.Assert.*
import org.junit.Test

/** v2.9 apikey 审查修复回归：状态心跳存活判断 */
class V29Test {
    @Test fun aliveFreshHeartbeat() {
        val now = 1_000_000L
        assertTrue(CoreState.State(true, null, now - 5_000).isAlive(now))
        assertTrue(CoreState.State(true, null, now - 35_000).isAlive(now))
    }

    @Test fun staleRunningIsNotAlive() {
        // 核心进程崩溃后残留的 running=true，心跳过期必须判死
        val now = 1_000_000L
        assertFalse(CoreState.State(true, null, now - 36_000).isAlive(now))
        assertFalse(CoreState.State(true, null, 0L).isAlive(now))
    }

    @Test fun notRunningIsNotAlive() {
        val now = 1_000_000L
        assertFalse(CoreState.State(false, "err", now).isAlive(now))
    }

    @Test fun futureTimestampIsNotAlive() {
        val now = 1_000_000L
        assertFalse(CoreState.State(true, null, now + 60_000).isAlive(now))
    }
}
