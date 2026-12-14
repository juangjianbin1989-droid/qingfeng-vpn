package com.jianbin.vpn

enum class ProxyMode(val label: String, val desc: String) {
    RULE("规则模式", "国内直连，国外走代理"),
    GLOBAL("全局模式", "全部流量走代理"),
    DIRECT("直连模式", "不走代理，直接上网")
}

enum class RuleAction(val label: String) { DIRECT("直连"), PROXY("代理"), REJECT("拒绝") }
enum class RuleType(val label: String) {
    DOMAIN_SUFFIX("域名后缀"), DOMAIN_KEYWORD("域名关键词"), IP_CIDR("IP段"),
    GEOIP_CN("国内IP(GEOIP,CN)"), GEOSITE_CN("国内域名(GEOSITE,CN)")
}

data class ProxyRule(val type: RuleType, val value: String, val action: RuleAction, val group: String = "") {
    fun serialize() = "${type.name}|${esc(value.trim().lowercase().removePrefix("*."))}|${action.name}|${esc(group)}"
    companion object {
        // 字段转义：组名/关键词含 | 或 % 时不破坏 | 分隔格式；旧格式无转义仍可读
        internal fun esc(v: String): String = v.replace("%", "%25").replace("|", "%7C")
            .replace("\n", "%0A").replace("\r", "%0D")
        internal fun unesc(v: String): String = v.replace("%7C", "|").replace("%7c", "|")
            .replace("%0A", "\n").replace("%0a", "\n").replace("%0D", "\r").replace("%0d", "\r")
            .replace("%25", "%")
        fun parse(s: String): ProxyRule? {
            val p = s.trim().split("|"); if (p.size !in 3..4) return null
            return runCatching {
                val type = RuleType.valueOf(p[0].trim().uppercase())
                val value = unesc(p[1]).trim().lowercase().removePrefix("*.")
                val action = RuleAction.valueOf(p[2].trim().uppercase())
                val group = if (p.size == 4) unesc(p[3]).trim() else ""
                // 备份/存储恢复必须 validate：脏规则不能绕过添加对话框的校验直接生效
                if (validate(type, value) != null) return null
                if (group.any { it.code < 0x20 } || group.length > 64) return null
                ProxyRule(type, value, action, group)
            }.getOrNull()
        }
        /** 返回错误信息，合法返回null */
        fun validate(type: RuleType, value: String): String? {
            val v = value.trim().lowercase().removePrefix("*.")
            if (v.isEmpty()) return "匹配内容不能为空"
            if (v.length > 253) return "匹配内容太长"
            if (v.contains("|") || v.any { it.isWhitespace() || it.code < 0x20 } || v.contains("://"))
                return "不能含空格、| 或协议头，只填域名/IP段"
            return when (type) {
                RuleType.IP_CIDR -> {
                    val ok = if (v.contains(":")) {
                        val parts = v.split("/")
                        when (parts.size) {
                            1 -> DnsValidate.isIpv6(parts[0])
                            2 -> DnsValidate.isIpv6(parts[0]) &&
                                (parts[1].toIntOrNull()?.let { it in 0..128 } ?: false)
                            else -> false
                        }
                    } else RuleEngine.cidrRange(if (v.contains("/")) v else "$v/32") != null
                    if (!ok) "IP段格式不对，如 1.2.3.0/24 或 2001:db8::/32" else null
                }
                RuleType.DOMAIN_SUFFIX ->
                    if (!v.contains(".") || !DnsValidate.isHostname(v)) "域名后缀如 example.com" else null
                RuleType.DOMAIN_KEYWORD ->
                    if (v.contains("/") || v.contains(":")) "关键词不能含 / 或 :" else null
                RuleType.GEOIP_CN, RuleType.GEOSITE_CN ->
                    if (v != "cn") "只支持 CN，如 cn" else null
            }
        }
    }
}

object RuleEngine {
    // 内置常用国内域名后缀（精简集，命中走直连）
    val cnDomainSuffixes = listOf(
        "cn", "baidu.com", "qq.com", "weixin.qq.com", "taobao.com", "tmall.com", "alipay.com",
        "jd.com", "bilibili.com", "zhihu.com", "weibo.com", "douyin.com", "toutiao.com",
        "163.com", "126.com", "sina.com.cn", "sohu.com", "iqiyi.com", "youku.com",
        "pinduoduo.com", "meituan.com", "dianping.com", "amap.com", "aliyun.com",
        "tencent.com", "bytedance.com", "xiaomi.com", "huawei.com", "gov.cn", "edu.cn"
    )
    // 内置主要国内IP段（精简集，非全量GeoIP；规则模式下这些段不进隧道）
    val cnCidrs = listOf(
        "1.0.1.0/24", "1.0.2.0/23", "1.0.8.0/21", "1.0.32.0/19", "1.1.0.0/24",
        "14.0.0.0/12", "27.0.0.0/12", "36.0.0.0/12", "39.0.0.0/12", "42.0.0.0/12",
        "49.0.0.0/12", "58.0.0.0/12", "59.0.0.0/12", "60.0.0.0/12", "61.0.0.0/12",
        "101.0.0.0/12", "103.0.0.0/14", "106.0.0.0/12", "110.0.0.0/12", "111.0.0.0/12",
        "112.0.0.0/12", "113.0.0.0/12", "114.0.0.0/12", "115.0.0.0/12", "116.0.0.0/12",
        "117.0.0.0/12", "118.0.0.0/12", "119.0.0.0/12", "120.0.0.0/12", "121.0.0.0/12",
        "122.0.0.0/12", "123.0.0.0/12", "124.0.0.0/12", "125.0.0.0/12", "139.0.0.0/12",
        "140.0.0.0/14", "144.0.0.0/14", "150.0.0.0/14", "153.0.0.0/14", "157.0.0.0/14",
        "159.0.0.0/14", "163.0.0.0/14", "167.0.0.0/14", "171.0.0.0/12", "175.0.0.0/12",
        "180.0.0.0/12", "182.0.0.0/12", "183.0.0.0/12", "202.0.0.0/12", "203.0.0.0/14",
        "210.0.0.0/12", "211.0.0.0/12", "218.0.0.0/12", "219.0.0.0/12", "220.0.0.0/12",
        "221.0.0.0/12", "222.0.0.0/12", "223.0.0.0/12"
    )
    val privateCidrs = listOf(
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
        "192.168.0.0/16", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"
    )

    fun ipToLong(ip: String): Long? {
        val p = ip.trim().split("."); if (p.size != 4) return null
        var v = 0L
        for (s in p) {
            // 前导零（如 010.0.0.1）在不同解析器里可能被当八进制，拒绝歧义写法
            if (s.length > 1 && s.startsWith("0")) return null
            if (!s.all { it.isDigit() }) return null
            val n = s.toIntOrNull() ?: return null; if (n !in 0..255) return null
            v = (v shl 8) or n.toLong()
        }
        return v
    }
    fun longToIp(v: Long) = "${(v shr 24) and 255}.${(v shr 16) and 255}.${(v shr 8) and 255}.${v and 255}"

    fun cidrRange(cidr: String): LongRange? {
        val parts = cidr.trim().split("/"); if (parts.size != 2) return null
        val ip = ipToLong(parts[0]) ?: return null
        val bits = parts[1].toIntOrNull() ?: return null
        if (bits !in 0..32) return null
        val size = 1L shl (32 - bits)
        val start = ip - (ip % size)
        return start..(start + size - 1)
    }

    fun ipInCidr(ip: String, cidr: String): Boolean {
        val v = ipToLong(ip) ?: return false
        val r = cidrRange(cidr) ?: return false
        return v in r
    }

    /** 判断一个域名或IP在规则模式下走哪边。自定义规则优先，其次内置国内，最后默认代理。 */
    fun ipv6InCidr(ip: String, cidr: String): Boolean {
        fun bytes(v: String): ByteArray? = runCatching {
            if (!DnsValidate.isIpv6(v)) null
            else java.net.InetAddress.getByName(v).address.takeIf { it.size == 16 }
        }.getOrNull()
        val ipBytes = bytes(ip) ?: return false
        val parts = cidr.split("/")
        val netBytes = bytes(parts[0]) ?: return false
        val bits = if (parts.size == 2) parts[1].toIntOrNull() ?: return false else 128
        if (bits !in 0..128) return false
        for (i in 0 until bits) {
            val mask = 1 shl (7 - i % 8)
            if ((ipBytes[i / 8].toInt() and mask) != (netBytes[i / 8].toInt() and mask)) return false
        }
        return true
    }

    fun decide(target: String, custom: List<ProxyRule>): Pair<RuleAction, String> {
        var t = target.trim().lowercase().removePrefix("https://").removePrefix("http://")
            .substringBefore("/")
        t = if (t.startsWith("[")) t.substringBefore("]").removePrefix("[")
            else if (DnsValidate.isIpv6(t)) t
            else t.substringBefore(":")
        val isIp = ipToLong(t) != null || DnsValidate.isIpv6(t)
        for (r in custom) {
            val rv = r.value.trim().lowercase().removePrefix("*.")
            val hit = when (r.type) {
                RuleType.DOMAIN_SUFFIX -> !isIp && (t == rv || t.endsWith("." + rv))
                RuleType.DOMAIN_KEYWORD -> !isIp && t.contains(rv)
                RuleType.IP_CIDR -> isIp && if (t.contains(":"))
                    ipv6InCidr(t, rv) else ipInCidr(t, if (rv.contains("/")) rv else rv + "/32")
                // 规则测试近似：内置精简 CN 段/域名集，非核心全量规则集
                RuleType.GEOIP_CN -> isIp && !t.contains(":") &&
                    cnCidrs.any { ipInCidr(t, it) }
                RuleType.GEOSITE_CN -> !isIp &&
                    cnDomainSuffixes.any { t == it || t.endsWith("." + it) }
            }
            if (hit) return r.action to "自定义规则 ${r.type.label} ${r.value}"
        }
        if (DnsValidate.isIpv6(t)) {
            val private6 = listOf("::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
            return if (private6.any { ipv6InCidr(t, it) }) RuleAction.DIRECT to "局域网/保留地址"
                else RuleAction.PROXY to "默认（国外IP）"
        }
        if (isIp) {
            if (privateCidrs.any { ipInCidr(t, it) }) return RuleAction.DIRECT to "局域网/保留地址"
            if (cnCidrs.any { ipInCidr(t, it) }) return RuleAction.DIRECT to "内置国内IP段"
            return RuleAction.PROXY to "默认（国外IP）"
        }
        if (cnDomainSuffixes.any { t == it || t.endsWith("." + it) }) return RuleAction.DIRECT to "内置国内域名"
        return RuleAction.PROXY to "默认（国外域名）"
    }

    /** IPv4全集减去排除段，生成CIDR列表（用于WireGuard AllowedIPs真分流） */
    fun complementCidrs(exclude: List<String>): List<String> {
        var ranges = listOf(0L..0xFFFFFFFFL)
        for (c in exclude) {
            val ex = cidrRange(c) ?: continue
            val next = mutableListOf<LongRange>()
            for (r in ranges) {
                if (ex.last < r.first || ex.first > r.last) { next.add(r); continue }
                if (ex.first > r.first) next.add(r.first..(ex.first - 1))
                if (ex.last < r.last) next.add((ex.last + 1)..r.last)
            }
            ranges = next
        }
        val out = mutableListOf<String>()
        for (r in ranges) {
            var start = r.first; val end = r.last
            while (start <= end) {
                var maxSize = 1L
                while (start % (maxSize * 2) == 0L && start + maxSize * 2 - 1 <= end && maxSize < (1L shl 32)) maxSize *= 2
                var bits = 32; var s = maxSize
                while (s > 1) { s = s shr 1; bits-- }
                out.add("${longToIp(start)}/$bits")
                start += maxSize
            }
        }
        return out
    }

    /**
     * 按模式改写WireGuard配置：AllowedIPs / DNS / 分应用。
     * directIps：连接时解析出的自定义直连域名IP（/32排除）。
     */
    @Suppress("LongParameterList", "CyclomaticComplexMethod")
    fun applyToConfig(
        configText: String, mode: ProxyMode, lanBypass: Boolean, ipv6: Boolean,
        dns: String?, excludedApps: Set<String>, directIps: List<String> = emptyList(),
        includedApps: Set<String> = emptySet()
    ): String {
        val allowed: List<String> = when (mode) {
            ProxyMode.GLOBAL -> if (lanBypass) complementCidrs(privateCidrs) else listOf("0.0.0.0/0")
            ProxyMode.RULE -> complementCidrs(privateCidrs + cnCidrs + directIps.map { "$it/32" })
            ProxyMode.DIRECT -> emptyList()
        }
        val allowedStr = (allowed + if (ipv6 && mode != ProxyMode.DIRECT) listOf("::/0") else emptyList()).joinToString(", ")
        var text = configText
        // AllowedIPs
        text = if (Regex("(?im)^\\s*AllowedIPs\\s*=.*$").containsMatchIn(text))
            text.replace(Regex("(?im)^\\s*AllowedIPs\\s*=.*$"), "AllowedIPs = $allowedStr")
        else text.replace("[Peer]", "[Peer]\nAllowedIPs = $allowedStr")
        // DNS：只允许 IP 列表写入配置，防换行注入改写 WireGuard 配置
        val safeDns = dns?.takeIf { DnsValidate.validatePlainDnsList(it) == null }
        if (!safeDns.isNullOrBlank()) {
            text = if (Regex("(?im)^\\s*DNS\\s*=.*$").containsMatchIn(text))
                text.replace(Regex("(?im)^\\s*DNS\\s*=.*$"), "DNS = $safeDns")
            else text.replace("[Interface]", "[Interface]\nDNS = $safeDns")
        }
        // 分应用排除：与配置里已有的 ExcludedApplications 合并，不静默忽略用户选择；
        // 包名白名单校验防换行/逗号注入
        val pkgRe = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")
        // 分应用 include 模式：IncludedApplications 与 Excluded 不能共存，
        // include 非空时只写 Included（减排除集在本函数外已处理语义）
        val safeIncluded = includedApps.filter { pkgRe.matches(it) }.toSortedSet()
        if (safeIncluded.isNotEmpty()) {
            text = text.replace(Regex("(?im)^\\s*ExcludedApplications\\s*=.*$\n?"), "")
            text = if (Regex("(?im)^\\s*IncludedApplications\\s*=.*$").containsMatchIn(text))
                text.replace(Regex("(?im)^\\s*IncludedApplications\\s*=.*$"),
                    "IncludedApplications = " + safeIncluded.joinToString(", "))
            else text.replace("[Interface]",
                "[Interface]\nIncludedApplications = " + safeIncluded.joinToString(", "))
            return text
        }
        val safeExcluded = excludedApps.filter { pkgRe.matches(it) }.toMutableSet()
        if (safeExcluded.isNotEmpty()) {
            val existing = Regex("(?im)^\\s*ExcludedApplications\\s*=\\s*(.*)$").find(text)
            if (existing != null) {
                existing.groupValues[1].split(",").map { it.trim() }
                    .filter { pkgRe.matches(it) }.forEach { safeExcluded.add(it) }
                text = text.replace(Regex("(?im)^\\s*ExcludedApplications\\s*=.*$"),
                    "ExcludedApplications = " + safeExcluded.sorted().joinToString(", "))
            } else {
                text = text.replace("[Interface]",
                    "[Interface]\nExcludedApplications = " + safeExcluded.sorted().joinToString(", "))
            }
        }
        return text
    }
}

/**
 * Clash rules 基础子集导入：DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/IP-CIDR/
 * IP-CIDR6/GEOIP,CN/GEOSITE,CN/MATCH 映射现有规则；不支持条数明示，
 * 不静默丢弃。DOMAIN 精确域名映射为后缀（略宽，导入时明示近似）。
 */
object ClashRuleImport {
    data class Result(
        val rules: List<ProxyRule>, val unsupported: Int,
        val total: Int, val matchTarget: String = ""
    )
    private const val MAX_RULES = 2000
    @Suppress("CyclomaticComplexMethod", "ComplexCondition",
        "LoopWithTooManyJumpStatements", "MagicNumber")
    fun parse(text: String, groupNames: Set<String> = emptySet()): Result {
        var inRules = false
        val out = mutableListOf<ProxyRule>()
        var unsupported = 0; var total = 0; var matchTarget = ""
        for (rawLine in text.lines()) {
            val line = rawLine.trimEnd()
            if (line.matches(Regex("^rules:\\s*$"))) { inRules = true; continue }
            if (inRules && line.matches(Regex("^[a-zA-Z-]+:.*")) &&
                !line.startsWith(" ") && !line.startsWith("-")) break
            if (!inRules) continue
            val t = line.trim()
            if (!t.startsWith("-")) continue
            val body = t.removePrefix("-").trim().trim('"', '\'')
            if (body.isEmpty()) continue
            total++
            val parts = body.split(",").map { it.trim() }
            val type = parts.getOrNull(0)?.uppercase() ?: ""
            if (type == "MATCH" || type == "FINAL") {
                matchTarget = parts.getOrNull(1) ?: ""
                if (matchTarget.uppercase() !in listOf("DIRECT", "PROXY"))
                    unsupported++
                continue
            }
            if (parts.size < 3) { unsupported++; continue }
            val value = parts[1].lowercase().removePrefix("*.")
            val target = parts[2]
            val (action, group) = when {
                target.equals("DIRECT", true) -> RuleAction.DIRECT to ""
                target.equals("PROXY", true) -> RuleAction.PROXY to ""
                target.equals("REJECT", true) ||
                    target.equals("REJECT-DROP", true) -> RuleAction.REJECT to ""
                target in groupNames -> RuleAction.PROXY to target
                // 未知目标按策略组名保留（组可能随订阅一并导入），
                // 连接时组不可用会明示，不静默改直连
                target.isNotBlank() && target.length <= 64 &&
                    target.none { it.code < 0x20 } -> RuleAction.PROXY to target
                else -> { unsupported++; continue }
            }
            val ruleType = when (type) {
                "DOMAIN", "DOMAIN-SUFFIX" -> RuleType.DOMAIN_SUFFIX
                "DOMAIN-KEYWORD" -> RuleType.DOMAIN_KEYWORD
                "IP-CIDR", "IP-CIDR6" -> RuleType.IP_CIDR
                "GEOIP" -> if (value == "cn") RuleType.GEOIP_CN else null
                "GEOSITE" -> if (value == "cn") RuleType.GEOSITE_CN else null
                else -> null
            }
            if (ruleType == null) { unsupported++; continue }
            val v = if (ruleType == RuleType.GEOIP_CN ||
                ruleType == RuleType.GEOSITE_CN) "cn" else value
            if (ProxyRule.validate(ruleType, v) != null) { unsupported++; continue }
            if (out.size >= MAX_RULES) { unsupported++; continue }
            out.add(ProxyRule(ruleType, v, action, group))
        }
        return Result(out, unsupported, total, matchTarget)
    }
}
