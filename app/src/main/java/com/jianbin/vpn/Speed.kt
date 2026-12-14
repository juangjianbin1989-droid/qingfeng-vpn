package com.jianbin.vpn

object SpeedMath {
    /** bytes + elapsedMs -> Mbps */
    fun mbps(bytes: Long, elapsedMs: Long): Double {
        if (bytes <= 0 || elapsedMs <= 0) return 0.0
        return bytes * 8.0 / (elapsedMs / 1000.0) / 1_000_000.0
    }
    fun fmtMbps(v: Double): String = when {
        v <= 0 -> "—"
        v < 1 -> "%.0f Kbps".format(v * 1000)
        v < 100 -> "%.1f Mbps".format(v)
        else -> "%.0f Mbps".format(v)
    }
    /** 按延迟排序：有延迟的在前升序，测不到的在后 */
    fun sortByLatency(nodes: List<NodeConfig>): List<NodeConfig> =
        nodes.sortedWith(compareBy({ if (it.latencyMs < 0) Long.MAX_VALUE else it.latencyMs }, { it.name }))
    fun fastest(nodes: List<NodeConfig>): NodeConfig? =
        nodes.filter { it.latencyMs >= 0 }.minByOrNull { it.latencyMs }
    fun latencyLabel(ms: Long): String = if (ms < 0) "超时" else "${ms}ms"
}
