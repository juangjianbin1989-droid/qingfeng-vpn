@file:Suppress("MaxLineLength", "MagicNumber", "LongMethod", "CyclomaticComplexMethod", "LargeClass", "NestedBlockDepth", "ComplexCondition", "ReturnCount", "LoopWithTooManyJumpStatements")
package com.jianbin.vpn

import kotlin.math.max
import kotlin.math.min

/**
 * v4.2 YueLink 式节点体验的纯逻辑层：
 * 地区分类、1–10 线路评分、只看可用、内置规则包、诊断判定。
 * 只学排版与功能思路，代码为 Nexa 自有实现。
 */
object NodeInsights {
    data class Region(val name: String, val code: String)

    val OTHER = Region("其他", "··")

    private data class RegionRule(
        val region: Region,
        val keywords: List<String>
    )

    // 顺序即分类条展示顺序；关键词同时覆盖中文、英文、城市与国旗。
    private val rules = listOf(
        RegionRule(Region("日本", "JP"), listOf(
            "日本", "东京", "大阪", "京都", "福冈", "名古屋", "札幌", "japan",
            "tokyo", "osaka", "kyoto", "fukuoka", "nagoya", "sapporo", "🇯🇵")),
        RegionRule(Region("香港", "HK"), listOf(
            "香港", "hong kong", "hongkong", "🇭🇰")),
        RegionRule(Region("台湾", "TW"), listOf(
            "台湾", "台灣", "台北", "台中", "高雄", "新竹", "taiwan", "taipei",
            "taichung", "kaohsiung", "🇹🇼")),
        RegionRule(Region("新加坡", "SG"), listOf(
            "新加坡", "狮城", "singapore", "🇸🇬")),
        RegionRule(Region("韩国", "KR"), listOf(
            "韩国", "韓國", "首尔", "首爾", "釜山", "korea", "seoul", "busan", "🇰🇷")),
        RegionRule(Region("美国", "US"), listOf(
            "美国", "美國", "洛杉矶", "洛杉磯", "旧金山", "舊金山", "硅谷", "西雅图",
            "纽约", "紐約", "芝加哥", "达拉斯", "休斯敦", "凤凰城", "拉斯维加斯",
            "迈阿密", "波特兰", "丹佛", "亚特兰大", "united states", "america",
            "los angeles", "san jose", "san francisco", "silicon valley", "seattle",
            "new york", "chicago", "dallas", "houston", "phoenix", "las vegas",
            "miami", "portland", "denver", "atlanta", "🇺🇸")),
        RegionRule(Region("英国", "GB"), listOf(
            "英国", "英國", "伦敦", "倫敦", "united kingdom", "britain",
            "london", "🇬🇧")),
        RegionRule(Region("德国", "DE"), listOf(
            "德国", "德國", "法兰克福", "法蘭克福", "柏林", "慕尼黑", "germany",
            "frankfurt", "berlin", "munich", "🇩🇪")),
        RegionRule(Region("法国", "FR"), listOf(
            "法国", "法國", "巴黎", "france", "paris", "🇫🇷")),
        RegionRule(Region("荷兰", "NL"), listOf(
            "荷兰", "荷蘭", "阿姆斯特丹", "netherlands", "amsterdam", "🇳🇱")),
        RegionRule(Region("加拿大", "CA"), listOf(
            "加拿大", "多伦多", "多倫多", "温哥华", "溫哥華", "蒙特利尔",
            "canada", "toronto", "vancouver", "montreal", "🇨🇦")),
        RegionRule(Region("澳大利亚", "AU"), listOf(
            "澳大利亚", "澳大利亞", "澳洲", "悉尼", "墨尔本", "墨爾本",
            "australia", "sydney", "melbourne", "🇦🇺")),
        RegionRule(Region("印度", "IN"), listOf(
            "印度", "孟买", "孟買", "德里", "india", "mumbai", "delhi", "🇮🇳")),
        RegionRule(Region("泰国", "TH"), listOf(
            "泰国", "泰國", "曼谷", "thailand", "bangkok", "🇹🇭")),
        RegionRule(Region("越南", "VN"), listOf(
            "越南", "胡志明", "河内", "河內", "vietnam", "ho chi minh", "hanoi", "🇻🇳")),
        RegionRule(Region("菲律宾", "PH"), listOf(
            "菲律宾", "菲律賓", "马尼拉", "馬尼拉", "philippines", "manila", "🇵🇭")),
        RegionRule(Region("俄罗斯", "RU"), listOf(
            "俄罗斯", "俄羅斯", "莫斯科", "russia", "moscow", "🇷🇺")),
        RegionRule(Region("中国", "CN"), listOf(
            "中国", "中國", "北京", "上海", "广州", "廣州", "深圳", "成都",
            "china", "beijing", "shanghai", "guangzhou", "shenzhen", "🇨🇳"))
    )

    private val codePatterns: Map<String, Regex> = rules.associate { rule ->
        rule.region.code to Regex(
            "(?<![a-z])" + rule.region.code.lowercase() + "(?![a-z])")
    }

    fun regionOf(node: NodeConfig): Region {
        val text = listOf(node.name, node.group, node.remark)
            .joinToString(" ").lowercase()
        for (rule in rules) {
            if (rule.keywords.any { text.contains(it) }) return rule.region
            if (codePatterns[rule.region.code]?.containsMatchIn(text) == true)
                return rule.region
        }
        // 名称看不出时才看主机名里的独立地区代码（如 jp01.example.com），
        // 避免把随机域名子串误判成地区。
        val host = node.endpoint.substringBeforeLast(":").trim('[', ']').lowercase()
        for (rule in rules) {
            val code = rule.region.code.lowercase()
            if (Regex("(^|[._-])$code([0-9]|[._-]|$)").containsMatchIn(host))
                return rule.region
        }
        return OTHER
    }

    enum class Status(val label: String) {
        AVAILABLE("可用"), TIMEOUT("超时"), STALE("延迟过期"),
        UNTESTED("未测"), UDP_UNTESTED("UDP未测")
    }

    fun status(node: NodeConfig, now: Long = System.currentTimeMillis()): Status = when {
        SpeedMath.freshLatency(node, now) >= 0 -> Status.AVAILABLE
        node.latencyMs >= 0 -> Status.STALE
        node.latencyAt > 0 -> Status.TIMEOUT
        node.protocol in listOf("wireguard", "hysteria2", "tuic") -> Status.UDP_UNTESTED
        else -> Status.UNTESTED
    }

    fun isAvailable(node: NodeConfig, now: Long = System.currentTimeMillis()): Boolean =
        status(node, now) == Status.AVAILABLE

    /**
     * 1–10 分线路评分（一位小数）：以新鲜延迟为主，下载速度小幅修正。
     * 未测=0（界面显示“未测”不显示分数），测过超时=1.0，过期延迟扣分。
     */
    fun score(node: NodeConfig, now: Long = System.currentTimeMillis()): Double {
        if (node.latencyMs < 0) return if (node.latencyAt > 0) 1.0 else 0.0
        val points = listOf(
            30.0 to 10.0, 80.0 to 9.6, 120.0 to 9.2, 180.0 to 8.7,
            250.0 to 8.1, 350.0 to 7.4, 500.0 to 6.5, 800.0 to 5.4,
            1200.0 to 4.3, 2000.0 to 3.0, 4000.0 to 1.8
        )
        val ms = node.latencyMs.toDouble()
        var value = when {
            ms <= points.first().first -> points.first().second
            ms >= points.last().first -> points.last().second
            else -> {
                val upper = points.first { ms <= it.first }
                val lower = points[points.indexOf(upper) - 1]
                val ratio = (ms - lower.first) / (upper.first - lower.first)
                lower.second + (upper.second - lower.second) * ratio
            }
        }
        if (node.speedMbps >= 30) value += min(0.5, (node.speedMbps - 30) / 200)
        else if (node.speedMbps in 0.01..1.99) value -= 0.4
        if (status(node, now) == Status.STALE) value -= 1.0
        return (max(1.0, min(10.0, value)) * 10).toInt() / 10.0
    }

    fun scoreLabel(node: NodeConfig, now: Long = System.currentTimeMillis()): String {
        val s = score(node, now)
        return if (s <= 0) status(node, now).label else "评分 %.1f".format(s)
    }

    /** 分类条：全部地区在前，其余按预置顺序，只列实际存在的地区并带数量。 */
    fun categories(nodes: List<NodeConfig>): List<Pair<Region, Int>> {
        val counts = nodes.groupingBy { regionOf(it) }.eachCount()
        val ordered = rules.map { it.region } + OTHER
        return ordered.mapNotNull { region ->
            counts[region]?.let { region to it }
        }
    }

    /**
     * 节点页筛选。只看可用时隐藏超时/过期/未测；当前选中节点始终保留，
     * 免得用户找不到自己正在用的节点（界面会标明它的真实状态）。
     */
    fun filter(
        nodes: List<NodeConfig>,
        regionName: String,
        onlyAvailable: Boolean,
        selectedId: String?,
        now: Long = System.currentTimeMillis()
    ): List<NodeConfig> = nodes.filter { node ->
        val regionOk = regionName.isBlank() || regionName == "全部地区" ||
            regionOf(node).name == regionName
        val availableOk = !onlyAvailable || isAvailable(node, now) ||
            node.id == selectedId
        regionOk && availableOk
    }

    fun sortByScore(
        nodes: List<NodeConfig>,
        now: Long = System.currentTimeMillis()
    ): List<NodeConfig> = nodes.sortedWith(
        compareByDescending<NodeConfig> { score(it, now) }
            .thenBy {
                val fresh = SpeedMath.freshLatency(it, now)
                if (fresh < 0) Long.MAX_VALUE else fresh
            }
            .thenBy { it.name }
    )

    /** 首页快捷节点：可用节点按评分取前几个；没有可用数据时退回已有延迟的。 */
    fun quickNodes(
        nodes: List<NodeConfig>,
        limit: Int = 3,
        now: Long = System.currentTimeMillis()
    ): List<NodeConfig> {
        val available = nodes.filter { isAvailable(it, now) }
        val pool = available.ifEmpty { nodes.filter { it.latencyMs >= 0 } }
        return sortByScore(pool, now).take(limit)
    }
}

/**
 * 内置规则包：规则直接写在 App 里，不用联网下载。
 * 中国直连走打包的 geosite-cn/geoip-cn 规则集（本地 .srs），其余为域名后缀规则。
 */
object BuiltinRulePacks {
    data class Pack(
        val key: String,
        val title: String,
        val desc: String,
        val domains: List<String>,
        val action: RuleAction,
        val locked: Boolean = false,
        val defaultOn: Boolean = true
    ) {
        val count: Int get() = domains.size
    }

    val packs: List<Pack> = listOf(
        Pack(
            key = "china",
            title = "中国直连",
            desc = "国内域名与 IP 直连（内置规则集，规则模式常开）",
            domains = listOf("geosite-cn", "geoip-cn"),
            action = RuleAction.DIRECT,
            locked = true
        ),
        Pack(
            key = "ai",
            title = "AI 服务",
            desc = "ChatGPT / Claude / Gemini 等走代理",
            domains = listOf(
                "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
                "claude.ai", "anthropic.com", "gemini.google.com",
                "generativelanguage.googleapis.com", "aistudio.google.com",
                "perplexity.ai", "copilot.microsoft.com", "x.ai", "grok.com",
                "midjourney.com", "huggingface.co", "poe.com"),
            action = RuleAction.PROXY
        ),
        Pack(
            key = "streaming",
            title = "流媒体",
            desc = "YouTube / Netflix / Spotify 等走代理",
            domains = listOf(
                "youtube.com", "youtu.be", "ytimg.com", "googlevideo.com",
                "netflix.com", "nflxvideo.net", "spotify.com", "scdn.co",
                "twitch.tv", "disneyplus.com", "hulu.com", "hbomax.com",
                "max.com", "primevideo.com", "soundcloud.com"),
            action = RuleAction.PROXY
        ),
        Pack(
            key = "social",
            title = "社交与常用国外站",
            desc = "X / Telegram / Google / GitHub 等走代理",
            domains = listOf(
                "x.com", "twitter.com", "twimg.com", "telegram.org", "t.me",
                "telegram.me", "instagram.com", "cdninstagram.com",
                "facebook.com", "fbcdn.net", "google.com", "gstatic.com",
                "googleapis.com", "googleusercontent.com", "gmail.com",
                "github.com", "githubusercontent.com", "github.io",
                "wikipedia.org", "discord.com", "discord.gg", "reddit.com",
                "whatsapp.com", "signal.org", "linkedin.com", "pinterest.com"),
            action = RuleAction.PROXY
        ),
        Pack(
            key = "ads",
            title = "广告拦截",
            desc = "常见广告与追踪域名直接拒绝",
            domains = SingBoxConfig.AD_DOMAINS,
            action = RuleAction.REJECT,
            defaultOn = false
        )
    )

    fun pack(key: String): Pack? = packs.firstOrNull { it.key == key }

    /** 已启用规则包展开成普通规则；广告包由 adBlock 开关单独控制，不在此重复。 */
    fun rules(enabledKeys: Set<String>): List<ProxyRule> {
        val out = mutableListOf<ProxyRule>()
        for (pack in packs) {
            if (pack.key == "ads") continue
            if (!pack.locked && pack.key !in enabledKeys) continue
            if (pack.key == "china") {
                out.add(ProxyRule(RuleType.GEOSITE_CN, "cn", RuleAction.DIRECT))
                out.add(ProxyRule(RuleType.GEOIP_CN, "cn", RuleAction.DIRECT))
            } else {
                pack.domains.forEach { domain ->
                    out.add(ProxyRule(RuleType.DOMAIN_SUFFIX, domain, pack.action))
                }
            }
        }
        return out
    }

    fun defaultEnabled(): Set<String> =
        packs.filter { it.defaultOn && it.key != "ads" }.map { it.key }.toSet()
}

/** 连接诊断的纯判定层：界面负责采集状态，这里负责给结论与修复建议。 */
object Diagnostics {
    enum class Level { OK, WARN, FAIL }

    data class Item(val level: Level, val title: String, val detail: String)
    data class Input(
        val hasNetwork: Boolean,
        val networkValidated: Boolean,
        val networkLabel: String,
        val vpnAuthorized: Boolean,
        val connected: Boolean,
        val connecting: Boolean,
        val coreAlive: Boolean,
        val nodeCount: Int,
        val selectedNodeName: String?,
        val selectedStatus: NodeInsights.Status?,
        val batteryWhitelisted: Boolean,
        val privateDnsMode: String,
        val encryptedDns: Boolean,
        val autoRecovery: Boolean,
        val legacyDevice: Boolean,
        val modeLabel: String
    )

    fun evaluate(input: Input): List<Item> {
        val out = mutableListOf<Item>()
        out.add(when {
            !input.hasNetwork -> Item(Level.FAIL, "网络", "当前无网络，先连 WiFi 或打开移动数据")
            !input.networkValidated -> Item(
                Level.WARN, "网络",
                "${input.networkLabel} 已连接但系统未确认能上网，可能是门户登录或信号问题")
            else -> Item(Level.OK, "网络", "${input.networkLabel} 正常")
        })
        out.add(when {
            input.nodeCount == 0 -> Item(Level.FAIL, "节点", "还没有节点，先去「导入」添加订阅或配置")
            input.selectedNodeName == null -> Item(Level.WARN, "节点", "未选中节点，点一个节点再连接")
            input.selectedStatus == NodeInsights.Status.TIMEOUT -> Item(
                Level.FAIL, "当前节点",
                "「${input.selectedNodeName}」测速超时，换一个节点或重新测速")
            input.selectedStatus == NodeInsights.Status.STALE -> Item(
                Level.WARN, "当前节点",
                "「${input.selectedNodeName}」延迟已过期，重新测速看评分")
            input.selectedStatus == NodeInsights.Status.UNTESTED ||
                input.selectedStatus == NodeInsights.Status.UDP_UNTESTED -> Item(
                Level.WARN, "当前节点",
                "「${input.selectedNodeName}」还没测速，先批量测延迟再选高分节点")
            else -> Item(Level.OK, "当前节点", "「${input.selectedNodeName}」可用")
        })
        out.add(when {
            input.connected && input.coreAlive ->
                Item(Level.OK, "连接", "已连接，核心运行中（${input.modeLabel}）")
            input.connecting -> Item(Level.WARN, "连接", "正在连接，老机首次启动可能要等一分钟")
            input.connected && !input.coreAlive -> Item(
                Level.FAIL, "连接", "界面显示已连接但核心没在跑，断开后重连")
            !input.vpnAuthorized -> Item(
                Level.WARN, "VPN 授权",
                "未授权或有其他 VPN 占用；如悦通等开着，先断开它再点连接允许")
            else -> Item(Level.OK, "连接", "未连接，点首页电源即可连接")
        })
        out.add(if (input.batteryWhitelisted)
            Item(Level.OK, "电池白名单", "已加入，后台不易被系统清掉")
        else Item(Level.WARN, "电池白名单", "未加入，国产系统杀后台是断连主因，建议加入"))
        out.add(when (input.privateDnsMode) {
            "hostname" -> Item(
                Level.WARN, "系统私有 DNS",
                "已指定私有 DNS，可能绕过 App 的 DNS 分流；连不上时改回自动")
            "opportunistic" -> Item(Level.OK, "系统私有 DNS", "自动模式")
            else -> Item(Level.OK, "系统私有 DNS", "关闭/自动")
        })
        out.add(if (input.encryptedDns)
            Item(Level.OK, "加密 DNS", "DoH/DoT 已开启")
        else Item(Level.WARN, "加密 DNS", "未开启，可在 DNS 设置里开 DoH 防泄漏"))
        out.add(if (input.autoRecovery)
            Item(Level.OK, "自动恢复", "断线重连与故障切换已开启")
        else Item(Level.WARN, "自动恢复", "未开启，断线后要手动重连，建议开启"))
        if (input.legacyDevice) out.add(Item(
            Level.WARN, "老机兼容",
            "本机走老机兼容模式（简化 TUN、启动超时放宽），连接慢属正常"))
        return out
    }

    fun summary(items: List<Item>): String {
        val fails = items.count { it.level == Level.FAIL }
        val warns = items.count { it.level == Level.WARN }
        return when {
            fails > 0 -> "发现 $fails 个问题，先按下面红色项处理"
            warns > 0 -> "基本可用，有 $warns 处可优化"
            else -> "全部正常"
        }
    }

    fun report(items: List<Item>): String =
        summary(items) + "\n\n" + items.joinToString("\n") { item ->
            val mark = when (item.level) {
                Level.OK -> "✓"; Level.WARN -> "!"; Level.FAIL -> "✗"
            }
            "$mark ${item.title}：${item.detail}"
        }
}

/** 外部 IP 检测多源解析（仪表盘）：单源 ipapi.co 易限流/被墙，多源自动切换。 */
object ExternalIp {
    private val IP_RE = Regex(
        """^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]*:[0-9a-fA-F:]+$""")
    fun isIp(s: String?): Boolean =
        !s.isNullOrBlank() && IP_RE.matches(s.trim())
    /** Cloudflare /cdn-cgi/trace 文本：ip=x.x.x.x 行。 */
    fun parseTrace(body: String): String? = body.lines()
        .firstOrNull { it.startsWith("ip=") }
        ?.removePrefix("ip=")?.trim()
        ?.takeIf { isIp(it) }
    /** ipify {"ip":..} / ipapi.co {ip,country_name,org} / ip-api {query,country,isp}。 */
    fun parseJson(body: String): String? = runCatching {
        val j = org.json.JSONObject(body)
        val ip = listOf("ip", "query").firstNotNullOfOrNull { k ->
            j.optString(k).takeIf { isIp(it) } } ?: return null
        val extra = listOf(
            j.optString("country_name").ifBlank { j.optString("country") },
            j.optString("org").ifBlank { j.optString("isp") })
            .filter { it.isNotBlank() && it != "null" }
        (listOf(ip) + extra).joinToString(" · ")
    }.getOrNull()
}

/** 日志过滤器（照截图）：通用/网络切换/DHCP + 脚本五类，未勾选排除。 */
object LogFilter {
    val CATEGORIES = listOf("通用", "网络切换", "DHCP",
        "脚本开始", "脚本完成", "脚本超时", "脚本异常", "脚本输出")
    fun categoryOf(line: String): String = when {
        line.contains("脚本") && (line.contains("开始") ||
            line.contains("启动")) -> "脚本开始"
        line.contains("脚本") && (line.contains("完成") ||
            line.contains("结束")) -> "脚本完成"
        line.contains("脚本") && line.contains("超时") -> "脚本超时"
        line.contains("脚本") && (line.contains("异常") ||
            line.contains("错误") || line.contains("失败")) -> "脚本异常"
        line.contains("脚本") -> "脚本输出"
        line.contains("DHCP", ignoreCase = true) ||
            line.contains("网关") || line.contains("本地 IP") -> "DHCP"
        line.contains("网络") || line.contains("WiFi") ||
            line.contains("蜂窝") || line.contains("切换") -> "网络切换"
        else -> "通用"
    }
    fun filter(lines: List<String>, selected: Set<String>): List<String> =
        lines.filter { categoryOf(it) in selected }
    /** 绿正常红异常（用户定）。 */
    fun isAbnormal(line: String): Boolean =
        listOf("失败", "错误", "异常", "超时", "error", "failed",
            "exception", "refused", "不可用", "查不到")
            .any { line.contains(it, ignoreCase = true) }
}

/** 文本编辑器格式：规则/策略一行一条，# 开头注释。 */
object TextEdit {
    fun rulesToText(rules: List<ProxyRule>): String =
        (listOf("# 格式：类型,内容,动作[,策略组]  类型：域名后缀/域名关键词/IP段/国内IP/国内域名  动作：直连/代理/拒绝") +
            rules.map { r ->
                listOf(r.type.label, r.value, r.action.label)
                    .plus(if (r.group.isNotBlank()) listOf(r.group) else emptyList())
                    .joinToString(",")
            }).joinToString("\n")
    /** 返回规则列表 to 错误行号列表（1 起）。 */
    fun parseRules(text: String): Pair<List<ProxyRule>, List<Int>> {
        val out = mutableListOf<ProxyRule>(); val bad = mutableListOf<Int>()
        text.lines().forEachIndexed { i, raw ->
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEachIndexed
            val p = line.split(",").map { it.trim() }
            val type = RuleType.values().firstOrNull {
                it.label == p.getOrNull(0) || it.name == p.getOrNull(0)?.uppercase() }
            val action = RuleAction.values().firstOrNull {
                it.label == p.getOrNull(2) || it.name == p.getOrNull(2)?.uppercase() }
            val value = p.getOrNull(1) ?: ""
            if (type == null || action == null || p.size !in 3..4 ||
                ProxyRule.validate(type, value) != null) bad.add(i + 1)
            else out.add(ProxyRule(type, value.lowercase(), action,
                p.getOrNull(3) ?: ""))
        }
        return out to bad
    }
    fun groupsToText(groups: List<PolicyGroup>): String =
        (listOf("# 格式：组名,类型,成员1|成员2（成员空=全部节点）  类型：手动选择/智能选择/延迟选择/故障转移/负载均衡",
            "# 内置组不用写，这里只编辑自定义组") +
            groups.filter { !it.builtin }.map { g ->
                "${g.name},${g.type.label},${g.memberNames.joinToString("|")}"
            }).joinToString("\n")
    fun parseGroups(text: String): Pair<List<PolicyGroup>, List<Int>> {
        val out = mutableListOf<PolicyGroup>(); val bad = mutableListOf<Int>()
        text.lines().forEachIndexed { i, raw ->
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEachIndexed
            val p = line.split(",", limit = 3).map { it.trim() }
            val type = GroupType.values().firstOrNull {
                it.label == p.getOrNull(1) || it.name == p.getOrNull(1)?.uppercase() }
            if (p.size < 2 || p[0].isBlank() || type == null) bad.add(i + 1)
            else out.add(PolicyGroup(p[0], type,
                (p.getOrNull(2) ?: "").split("|").map { it.trim() }
                    .filter { it.isNotEmpty() }))
        }
        return out to bad
    }
}
