package com.jianbin.vpn

/** 策略组（Surge/Clash式）：手动选择 / 延迟优选(url-test) / 故障转移(fallback) / 负载均衡 */
enum class GroupType(val label: String, val desc: String) {
    SELECT("手动选择", "自己点哪个用哪个"),
    SMART("智能选择", "自动挑可用最优，坏了自动换"),
    URL_TEST("延迟选择", "按延迟最低自动选"),
    FALLBACK("故障转移", "按顺序用，坏了自动换下一个"),
    LOAD_BALANCE("负载均衡", "每次连接轮换节点分摊")
}

data class PolicyGroup(
    val name: String,
    val type: GroupType,
    val memberNames: List<String> = emptyList(), // 空 = 全部节点
    val testUrl: String = "https://www.gstatic.com/generate_204",
    val builtin: Boolean = false
) {
    fun members(nodes: List<NodeConfig>): List<NodeConfig> =
        when {
            memberNames.isEmpty() && builtin -> nodes
            memberNames.isEmpty() -> emptyList()
            // 成员可写 name 或 name@endpoint（同名节点靠 endpoint 区分）；
            // 纯 name 时同名全部纳入，不只取第一个丢其余
            else -> memberNames.flatMap { m ->
                // 节点名本身可含 @：精确名优先，无精确名才按 name@endpoint 拆
                val exact = nodes.filter { it.name == m }
                val at = m.lastIndexOf('@')
                if (exact.isNotEmpty() || at <= 0) exact else nodes.filter {
                    it.name == m.substring(0, at) && it.endpoint == m.substring(at + 1)
                }
            }.distinctBy { it.id }
        }

    /** 解析当前应使用的节点。selectedId=手动选中；rrCounter=负载均衡轮换计数；tried=已失败节点id */
    fun resolve(nodes: List<NodeConfig>, selectedId: String?, rrCounter: Int = 0, tried: Set<String> = emptySet()): NodeConfig? {
        val pool = members(nodes).filter { it.id !in tried }
        if (pool.isEmpty()) return null
        return when (type) {
            GroupType.SELECT -> pool.firstOrNull { it.id == selectedId } ?: pool.first()
            GroupType.SMART -> SpeedMath.fastest(pool) ?: pool.first()
            GroupType.URL_TEST -> SpeedMath.fastest(pool) ?: pool.firstOrNull { it.id == selectedId } ?: pool.first()
            // FALLBACK：有新鲜延迟数据时用最快的可达节点，无数据按顺序第一个
            GroupType.FALLBACK -> SpeedMath.fastest(pool) ?: pool.first()
            GroupType.LOAD_BALANCE -> pool[((rrCounter % pool.size) + pool.size) % pool.size]
        }
    }
}

object PolicyGroups {
    val builtins = listOf(
        PolicyGroup("单独选节点", GroupType.SELECT, builtin = true),
        PolicyGroup("智能选择", GroupType.SMART, builtin = true),
        PolicyGroup("延迟选择", GroupType.URL_TEST, builtin = true),
        PolicyGroup("手动选择", GroupType.SELECT, builtin = true),
        PolicyGroup("故障转移", GroupType.FALLBACK, builtin = true),
        PolicyGroup("负载均衡", GroupType.LOAD_BALANCE, builtin = true)
    )
    fun all(custom: List<PolicyGroup>): List<PolicyGroup> =
        // 订阅组与内置组同名时用订阅组（带成员限定），不能被内置空组吞掉
        builtins.filter { b -> custom.none { it.name == b.name } } + custom
    // 字段转义：组名/成员名含 | 或逗号（订阅节点名常见）时不破坏分隔格式；旧格式仍可读
    private fun esc(v: String): String = v.replace("%", "%25").replace("|", "%7C")
        .replace(",", "%2C").replace("\n", "%0A").replace("\r", "%0D")
    private fun unesc(v: String): String = v.replace("%7C", "|").replace("%7c", "|")
        .replace("%2C", ",").replace("%2c", ",")
        .replace("%0A", "\n").replace("%0a", "\n").replace("%0D", "\r").replace("%0d", "\r")
        .replace("%25", "%")
    fun serialize(groups: List<PolicyGroup>): String =
        groups.filter { !it.builtin }.joinToString("\n") {
            listOf(esc(it.name), it.type.name,
                it.memberNames.joinToString(",") { m -> esc(m) }, esc(it.testUrl)).joinToString("|")
        }
    fun parse(raw: String): List<PolicyGroup> = raw.lines().mapNotNull { line ->
        val p = line.trim().split("|"); if (p.size < 2) return@mapNotNull null
        runCatching {
            val name = unesc(p[0]).trim()
            // 备份/存储恢复校验：脏组名/成员/testUrl 不能直接生效
            if (name.isBlank() || name.length > 128 || name.any { it.code < 0x20 })
                return@runCatching null
            val members = if (p.size > 2 && p[2].isNotBlank())
                p[2].split(",").map { unesc(it).trim() }
                    .filter { it.isNotBlank() && it.length <= 128 && it.none { c -> c.code < 0x20 } }
                    .distinct()
            else emptyList()
            val testUrl = if (p.size > 3) unesc(p[3]).trim() else ""
            val safeUrl = testUrl.takeIf {
                (it.startsWith("https://") || it.startsWith("http://")) &&
                    it.none { c -> c.isWhitespace() || c.code < 0x20 }
            } ?: "https://www.gstatic.com/generate_204"
            PolicyGroup(name, GroupType.valueOf(p[1].trim().uppercase()), members, safeUrl)
        }.getOrNull()
    }
}
