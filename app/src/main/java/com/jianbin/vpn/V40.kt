@file:Suppress("MaxLineLength", "MagicNumber", "LongMethod", "CyclomaticComplexMethod", "LargeClass", "NestedBlockDepth", "ComplexCondition", "ReturnCount")

package com.jianbin.vpn

import org.json.JSONObject

/** v4.0 纯逻辑：版本比较 / Release 解析 / 请求记录（可单测，不依赖安卓运行时） */
object UpdateLogic {
    /** "v4.1" / "4.1.2" -> [4,1,2]；非法返回空 */
    fun parseVersion(s: String): List<Int> {
        val t = s.trim().removePrefix("v").removePrefix("V")
            .substringBefore("-").substringBefore("+")
        if (t.isEmpty()) return emptyList()
        val parts = t.split(".")
        if (parts.any { it.isEmpty() || it.any { c -> !c.isDigit() } }) return emptyList()
        return parts.map { it.toInt() }
    }
    /** latest 是否比 current 新 */
    fun isNewer(latest: String, current: String): Boolean {
        val a = parseVersion(latest); val b = parseVersion(current)
        if (a.isEmpty() || b.isEmpty()) return false
        for (i in 0 until maxOf(a.size, b.size)) {
            val x = a.getOrElse(i) { 0 }; val y = b.getOrElse(i) { 0 }
            if (x != y) return x > y
        }
        return false
    }
    data class Release(val tag: String, val name: String, val notes: String, val url: String)
    /** GitHub /releases/latest JSON -> Release；缺字段返回 null */
    fun parseRelease(json: String): Release? = runCatching {
        val o = JSONObject(json)
        val tag = o.optString("tag_name").trim()
        val url = o.optString("html_url").trim()
        if (tag.isEmpty() || !url.startsWith("https://github.com/")) null
        else Release(tag, o.optString("name").trim(),
            o.optString("body").trim().take(600), url)
    }.getOrNull()
    /** 每天最多自动查一次 */
    fun shouldAutoCheck(lastCheckMs: Long, nowMs: Long): Boolean =
        nowMs - lastCheckMs >= 24L * 3600 * 1000
}

/** 请求列表一条记录。action: proxy/direct/reject */
data class RequestEntry(
    val ts: Long, val host: String, val action: String,
    val outbound: String, val rule: String, val up: Long, val down: Long
) {
    fun serialize(): String = listOf(ts.toString(), host, action, outbound, rule,
        up.toString(), down.toString()).joinToString("|") { it.replace("|", " ").replace("\n", " ") }
    companion object {
        fun parse(line: String): RequestEntry? {
            val p = line.split("|")
            if (p.size < 7) return null
            return RequestEntry(p[0].toLongOrNull() ?: return null, p[1], p[2], p[3], p[4],
                p[5].toLongOrNull() ?: 0, p[6].toLongOrNull() ?: 0)
        }
        /** sing-box clash_api /connections JSON -> 记录列表（真数据） */
        fun fromClashJson(json: String, nowMs: Long): List<RequestEntry> = runCatching {
            val arr = JSONObject(json).optJSONArray("connections") ?: return emptyList()
            (0 until arr.length()).mapNotNull { i ->
                val c = arr.optJSONObject(i) ?: return@mapNotNull null
                val meta = c.optJSONObject("metadata")
                val host = meta?.optString("host")?.takeIf { it.isNotBlank() }
                    ?: meta?.optString("destinationIP")?.takeIf { it.isNotBlank() }
                    ?: return@mapNotNull null
                val chains = c.optJSONArray("chains")
                val chain = if (chains != null && chains.length() > 0)
                    chains.optString(chains.length() - 1) else ""
                val rule = c.optString("rule")
                val action = when {
                    chain == "direct" || rule.contains("direct", true) -> "direct"
                    chain.isBlank() -> "reject"
                    else -> "proxy"
                }
                RequestEntry(nowMs, host, action,
                    if (chain.isBlank()) "—" else chain,
                    rule.ifBlank { "—" },
                    c.optLong("upload"), c.optLong("download"))
            }
        }.getOrDefault(emptyList())
        /** 合并新旧：同 host+action 更新流量与时间，cap 上限防数据量爆炸 */
        fun merge(old: List<RequestEntry>, fresh: List<RequestEntry>, cap: Int = 300): List<RequestEntry> {
            val map = LinkedHashMap<String, RequestEntry>()
            (fresh + old).forEach { e ->
                val k = e.host + "|" + e.action + "|" + e.outbound
                if (!map.containsKey(k)) map[k] = e
            }
            return map.values.sortedByDescending { it.ts }.take(cap)
        }
    }
}
