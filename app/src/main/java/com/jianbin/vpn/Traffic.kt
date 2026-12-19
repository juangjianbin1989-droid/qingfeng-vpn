package com.jianbin.vpn

/** 流量统计（本地）：连接日志条目与聚合。只存本机，不外传。 */
@Suppress("MagicNumber")
data class TrafficEntry(val ts: Long, val host: String, val policy: String,
                        val iface: String, val down: Long, val up: Long) {
    fun serialize(): String = listOf(ts, esc(host), esc(policy), esc(iface), down, up)
        .joinToString("|")
    companion object {
        private fun esc(v: String) = v.replace("%", "%25").replace("|", "%7C")
            .replace("\n", "%0A")
        private fun unesc(v: String) = v.replace("%7C", "|").replace("%0A", "\n")
            .replace("%25", "%")
        fun parse(line: String): TrafficEntry? {
            val p = line.split("|"); if (p.size != 6) return null
            return runCatching { TrafficEntry(p[0].toLong(), unesc(p[1]), unesc(p[2]),
                unesc(p[3]), p[4].toLong(), p[5].toLong()) }.getOrNull()
        }
    }
}

data class TrafficRow(val key: String, val requests: Int, val down: Long, val up: Long) {
    val total: Long get() = down + up
}

@Suppress("MagicNumber", "CyclomaticComplexMethod")
object TrafficStats {
    /** trafficHist 脏行防崩：只认 yyyy-MM-dd 日期段，坏行跳过（Q-21） */
    fun parseHist(raw: String): List<Pair<String, Long>> =
        raw.lines().mapNotNull { line ->
            val p = line.trim().split(Regex("\\s+"))
            if (p.size != 2 || !p[0].matches(Regex("^\\d{4}-\\d{2}-\\d{2}$"))) null
            else p[0].substring(5) to (p[1].toLongOrNull() ?: 0L)
        }
    enum class Period { TODAY, THIS_MONTH, LAST_MONTH }
    enum class GroupBy { HOST, POLICY, IFACE }

    fun aggregate(entries: List<TrafficEntry>, period: Period, groupBy: GroupBy,
                  now: Long = System.currentTimeMillis()): List<TrafficRow> {
        val cal = java.util.Calendar.getInstance().apply { timeInMillis = now }
        val y = cal.get(java.util.Calendar.YEAR); val m = cal.get(java.util.Calendar.MONTH)
        val d = cal.get(java.util.Calendar.DAY_OF_MONTH)
        fun inPeriod(ts: Long): Boolean {
            val c = java.util.Calendar.getInstance().apply { timeInMillis = ts }
            val cy = c.get(java.util.Calendar.YEAR); val cm = c.get(java.util.Calendar.MONTH)
            return when (period) {
                Period.TODAY -> cy == y && cm == m &&
                    c.get(java.util.Calendar.DAY_OF_MONTH) == d
                Period.THIS_MONTH -> cy == y && cm == m
                Period.LAST_MONTH -> (cy == y && cm == m - 1) ||
                    (m == 0 && cy == y - 1 && cm == 11)
            }
        }
        return entries.filter { inPeriod(it.ts) }
            .groupBy { when (groupBy) {
                GroupBy.HOST -> it.host; GroupBy.POLICY -> it.policy
                GroupBy.IFACE -> it.iface } }
            .map { (k, v) -> TrafficRow(k, v.size, v.sumOf { it.down }, v.sumOf { it.up }) }
            .sortedByDescending { it.total }
    }
}
