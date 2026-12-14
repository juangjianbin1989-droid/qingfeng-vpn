package com.jianbin.vpn

import java.util.Base64

data class NodeConfig(
    val id: String,
    val name: String,
    val endpoint: String,
    val configText: String,
    var latencyMs: Long = -1,
    var group: String = "默认分组",
    var favorite: Boolean = false,
    var remark: String = "",
    var speedMbps: Double = 0.0,
    var protocol: String = "wireguard",
    var source: String = "", // subscription/manual, independent of display group
    var latencyAt: Long = 0 // 延迟测量时间戳，过期不参与优选
)

object ConfigParser {
    fun parseMany(raw: String): List<NodeConfig> = parseAll(raw).first

    /** 解析节点+策略组（Clash订阅含proxy-groups） */
    fun parseAll(raw: String): Pair<List<NodeConfig>, List<PolicyGroup>> {
        val groups = ProtocolParser.parseClashGroups(raw)
        return parseManyInternal(raw) to groups
    }

    private fun parseManyInternal(raw: String): List<NodeConfig> {
        var text = raw.trim()
        if (text.isEmpty()) return emptyList()
        if (!text.contains("[Interface]")) {
            val proxies = ProtocolParser.parseSubscription(text)
            if (proxies.isNotEmpty()) {
                val nodes = proxies.mapIndexed { i, pn ->
                    NodeConfig("x${System.nanoTime()}_$i", pn.name,
                        "${pn.server}:${pn.port}", pn.toJson(), protocol = pn.protocol)
                }
                return applyUnsupportedMarkers(text, nodes)
            }
        }
        if (!text.contains("[Interface]")) {
            // try base64 subscription
            val decoded = runCatching {
                String(Base64.getMimeDecoder().decode(text.replace("\\s".toRegex(), "")))
            }.getOrNull()
            if (decoded != null && decoded.contains("[Interface]")) text = decoded
            else return emptyList()
        }
        val starts = Regex("\\[Interface\\]").findAll(text).map { m ->
            // include a preceding "# name" comment line if present
            val before = text.substring(0, m.range.first)
            val lastNl = before.trimEnd().lastIndexOf('\n')
            val prevLine = before.trimEnd().substring(lastNl + 1).trim()
            if (prevLine.startsWith("#")) before.trimEnd().length - prevLine.length else m.range.first
        }.toList()
        val blocks = starts.mapIndexed { i, s ->
            text.substring(s, if (i + 1 < starts.size) starts[i + 1] else text.length)
                .lines().filter { !it.contains("://") }.joinToString("\n").trim()
        }.filter { it.contains("[Interface]") }
        val wg = blocks.mapIndexedNotNull { i, block -> parseOne(block, i) }
        // 混合粘贴：WireGuard块 + 机场链接行一起导入（备份恢复场景）
        val links = ProtocolParser.parseSubscription(text.lines()
            .filter { it.contains("://") }.joinToString("\n"))
            .mapIndexed { i, pn -> NodeConfig("x${System.nanoTime()}_m$i", pn.name,
                "${pn.server}:${pn.port}", pn.toJson(), protocol = pn.protocol) }
        return applyUnsupportedMarkers(text, wg + links)
    }

    /** 备份头 #QINGFENG-UNSUPPORTED <b64> 标记贴回其后第一个同名/顺序节点 */
    private fun applyUnsupportedMarkers(
        text: String, nodes: List<NodeConfig>
    ): List<NodeConfig> {
        val reasons = text.lines().mapNotNull { line ->
            val t = line.trim()
            if (!t.startsWith("#QINGFENG-UNSUPPORTED ")) null
            else runCatching {
                String(Base64.getMimeDecoder().decode(
                    t.removePrefix("#QINGFENG-UNSUPPORTED ").trim()))
            }.getOrNull()
        }
        if (reasons.isEmpty()) return nodes
        var idx = 0
        return nodes.map { n ->
            val pn = if (n.protocol == "wireguard") null
                else proxyNodeFromJson(n.configText)
            if (pn != null && pn.extraUnsupported.isBlank() && idx < reasons.size) {
                val reason = reasons[idx++]
                n.copy(configText = pn.copy(extraUnsupported = reason).toJson())
            } else n
        }
    }

    fun parseOne(block: String, index: Int = 0): NodeConfig? {
        if (!block.contains("PrivateKey")) return null
        val endpoint = Regex("(?im)^\\s*Endpoint\\s*=\\s*(\\S+)").find(block)?.groupValues?.get(1) ?: return null
        val nameLine = Regex("(?im)^\\s*#\\s*(.+)$").find(block)?.groupValues?.get(1)?.trim()
        val host = endpoint.substringBeforeLast(":").trim('[', ']')
        val name = nameLine?.takeIf { it.isNotEmpty() } ?: host
        return NodeConfig(
            id = "n${System.nanoTime()}_$index",
            name = name,
            endpoint = endpoint,
            configText = block.trim() + "\n",
        )
    }

    /** 备份头里的规则/策略组（base64），粘贴/扫码导入时恢复；订阅更新不走这里 */
    fun parseBackupMeta(raw: String): Pair<List<ProxyRule>, List<PolicyGroup>> {
        var rules = emptyList<ProxyRule>(); var groups = emptyList<PolicyGroup>()
        fun decodeB64(v: String): String? {
            // 兼容标准/urlsafe/缺 padding/带换行的备份头
            var t = v.trim().replace("-", "+").replace("_", "/").replace("\\s".toRegex(), "")
            while (t.length % 4 != 0) t += "="
            return runCatching { String(Base64.getMimeDecoder().decode(t)) }.getOrNull()
        }
        for (line in raw.lines()) {
            val t = line.trim()
            runCatching {
                when {
                    // ProxyRule.parse 内含 validate，脏规则在此被过滤不生效
                    t.startsWith("#QINGFENG-RULES ") ->
                        decodeB64(t.removePrefix("#QINGFENG-RULES "))?.let { decoded ->
                            rules = decoded.lines().mapNotNull { ProxyRule.parse(it.trim()) }
                        }
                    t.startsWith("#QINGFENG-GROUPS ") ->
                        decodeB64(t.removePrefix("#QINGFENG-GROUPS "))?.let { decoded ->
                            groups = PolicyGroups.parse(decoded)
                        }
                }
            }
        }
        return rules to groups
    }

    fun endpointHostPort(endpoint: String): Pair<String, Int>? {
        val ep = endpoint.trim()
        val idx = ep.lastIndexOf(':')
        if (idx <= 0) return null
        val host = ep.substring(0, idx).trim('[', ']')
        val port = ep.substring(idx + 1).trim().toIntOrNull() ?: return null
        if (host.isEmpty() || port !in 1..65535) return null
        if (host.any { it.isWhitespace() || it in "/\\@#?" }) return null
        // 非 IPv6 主机不能含冒号（多冒号只允许 IPv6 字面量）
        if (host.contains(":") && !DnsValidate.isIpv6(host)) return null
        return host to port
    }
}
