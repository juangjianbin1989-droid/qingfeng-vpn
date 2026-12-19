package com.jianbin.vpn

/** Surge 文本配置：[Proxy]/[Proxy Group]/[Rule] 解析、导出、语法检查 */
object SurgeConfig {
    data class Parsed(val nodes: List<NodeConfig>, val groups: List<PolicyGroup>,
                      val rules: List<ProxyRule>, val errors: List<String>,
                      val warnings: List<String> = emptyList())
    data class ExportResult(val text: String, val skipped: Int)

    @Suppress("CyclomaticComplexMethod", "LongMethod", "MagicNumber")
    fun parse(text: String): Parsed {
        val nodes = mutableListOf<NodeConfig>(); val groups = mutableListOf<PolicyGroup>()
        val rules = mutableListOf<ProxyRule>(); val errors = mutableListOf<String>()
        val warnings = mutableListOf<String>()
        var section = ""
        text.lines().forEachIndexed { idx, raw ->
            val line = raw.trim(); val no = idx + 1
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) return@forEachIndexed
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.trim('[', ']').lowercase(); return@forEachIndexed
            }
            when (section) {
                "proxy" -> {
                    val eq = line.indexOf('=')
                    if (eq <= 0) { errors.add("第${no}行：代理缺少 ="); return@forEachIndexed }
                    val name = line.substring(0, eq).trim()
                    val parts = line.substring(eq + 1).split(",").map { it.trim() }
                    if (parts.size < 3) { errors.add("第${no}行：代理参数不足"); return@forEachIndexed }
                    val type = parts[0].lowercase(); val server = parts[1]
                    val port = parts[2].toIntOrNull()
                    if (port == null) { errors.add("第${no}行：端口不是数字"); return@forEachIndexed }
                    val kv = parts.drop(3).mapNotNull {
                        val i = it.indexOf('='); if (i > 0) it.substring(0, i).trim().lowercase() to
                            it.substring(i + 1).trim() else null }.toMap()
                    val proto = when (type) {
                        "ss", "shadowsocks" -> "shadowsocks"; "socks5" -> "socks"
                        else -> type }
                    val pn = ProxyNode(name = name, protocol = proto, server = server,
                        port = port, uuid = kv["username"] ?: kv["uuid"] ?: "",
                        password = kv["password"] ?: "",
                        method = kv["encrypt-method"] ?: kv["method"] ?: "",
                        security = if (kv["tls"] == "true") "tls" else "",
                        sni = kv["sni"] ?: "")
                    nodes.add(NodeConfig("surge${no}_${name.hashCode()}", name,
                        "$server:$port", pn.toJson(), protocol = proto, source = "surge"))
                }
                "proxy group" -> {
                    val eq = line.indexOf('=')
                    if (eq <= 0) { errors.add("第${no}行：策略组缺少 ="); return@forEachIndexed }
                    val name = line.substring(0, eq).trim()
                    val parts = line.substring(eq + 1).split(",").map { it.trim() }
                    val type = when (parts.firstOrNull()?.lowercase()) {
                        "url-test", "smart" -> GroupType.URL_TEST
                        "fallback" -> GroupType.FALLBACK
                        "load-balance" -> GroupType.LOAD_BALANCE
                        else -> GroupType.SELECT }
                    val members = parts.drop(1).filter { !it.contains("=") }
                    if (parts.firstOrNull()?.lowercase() == "smart")
                        warnings.add("第${no}行：smart 组按延迟选择（url-test）近似导入")
                    when {
                        name.length > 128 ->
                            errors.add("第${no}行：策略组名太长（最多128字），已跳过")
                        members.any { it.length > 128 } ->
                            errors.add("第${no}行：成员名太长（最多128字），已跳过该组")
                        else -> groups.add(PolicyGroup(name, type, members))
                    }
                }
                "rule" -> {
                    val parts = line.split(",").map { it.trim() }
                    if (parts.size < 2) { errors.add("第${no}行：规则参数不足"); return@forEachIndexed }
                    if (parts[0].uppercase() == "FINAL") {
                        if (!parts[1].equals("PROXY", true))
                            errors.add("第${no}行：FINAL,${parts[1]} 不支持（默认走代理），已跳过")
                        return@forEachIndexed
                    }
                    val action = when (parts.getOrNull(2)?.uppercase()) {
                        "DIRECT" -> RuleAction.DIRECT; "REJECT" -> RuleAction.REJECT
                        else -> RuleAction.PROXY }
                    val group = parts.getOrNull(2)?.takeIf {
                        it.uppercase() !in listOf("DIRECT", "REJECT", "PROXY") } ?: ""
                    val type = when (parts[0].uppercase()) {
                        "DOMAIN-SUFFIX", "DOMAIN" -> RuleType.DOMAIN_SUFFIX
                        "DOMAIN-KEYWORD" -> RuleType.DOMAIN_KEYWORD
                        "IP-CIDR", "IP-CIDR6" -> RuleType.IP_CIDR
                        "GEOIP" -> RuleType.GEOIP_CN
                        "GEOSITE" -> RuleType.GEOSITE_CN
                        else -> null }
                    when {
                        type == null ->
                            errors.add("第${no}行：不支持的规则类型 ${parts[0]}")
                        group.length > 128 ->
                            errors.add("第${no}行：规则指向的组名太长（最多128字），已跳过")
                        else -> {
                            val value = if (type in listOf(RuleType.GEOIP_CN, RuleType.GEOSITE_CN))
                                parts[1].lowercase() else parts[1]
                            val err = ProxyRule.validate(type, value)
                            if (err != null) errors.add("第${no}行：规则无效（$err），已跳过")
                            else {
                                if (parts[0].uppercase() == "DOMAIN")
                                    warnings.add("第${no}行：DOMAIN 精确域名按后缀近似")
                                rules.add(ProxyRule(type, value, action, group))
                            }
                        }
                    }
                }
            }
        }
        return Parsed(nodes, groups, rules, errors, warnings)
    }

    fun export(nodes: List<NodeConfig>, groups: List<PolicyGroup>,
               rules: List<ProxyRule>): String = exportWithReport(nodes, groups, rules).text

    /** 导出不静默、不降级：表达不了的节点/规则写注释行明示并计数（Q-05/Q-08） */
    @Suppress("CyclomaticComplexMethod", "MagicNumber", "LongMethod")
    fun exportWithReport(nodes: List<NodeConfig>, groups: List<PolicyGroup>,
                         rules: List<ProxyRule>): ExportResult {
        var skipped = 0
        val sb = StringBuilder()
        sb.append("[Proxy]\n")
        nodes.forEach { n ->
            val pn = proxyNodeFromJson(n.configText)?.normalized()
            val badName = n.name.any { it == ',' || it == '=' || it == '\n' || it == '\r' }
            val lossy = pn != null && (pn.security == "reality" ||
                pn.network !in listOf("tcp", "") || pn.extraUnsupported.isNotBlank() ||
                pn.plugin.isNotBlank() || pn.encryption !in listOf("", "none") ||
                pn.flow.isNotEmpty() || pn.publicKey.isNotEmpty() || pn.shortId.isNotEmpty() ||
                pn.obfs.isNotEmpty() || pn.congestion.isNotEmpty() || pn.serverPorts.isNotBlank() ||
                pn.pinSha256.isNotEmpty() || pn.insecure || pn.alpn.isNotEmpty() ||
                pn.host.isNotEmpty() || pn.path.isNotEmpty() || pn.alterId != 0 ||
                pn.udpRelayMode.isNotEmpty() || pn.zeroRtt || pn.hopIntervalSec != 0 ||
                pn.packetEncoding.isNotEmpty() || pn.disableSni ||
                pn.xhttpMode.isNotEmpty() || pn.xhttpExtra.isNotEmpty() ||
                pn.wsEarlyData != 0 || pn.domainStrategy.isNotEmpty() ||
                pn.upMbps != 0 || pn.downMbps != 0 ||
                listOf(pn.uuid, pn.password, pn.method, pn.sni, pn.server)
                    .any { v -> v.any { it == ',' || it == '=' || it == '\n' } })
            when {
                pn == null -> { skipped++
                    sb.append("# 未导出（WireGuard/损坏节点，Surge文本表达不了）: ${n.name}\n") }
                badName -> { skipped++
                    sb.append("# 未导出（节点名含逗号/等号）: ${n.name.replace('\n', ' ')}\n") }
                lossy -> { skipped++
                    sb.append("# 参数不全，未导出（Reality/ws等Surge文本表达不了，防明文降级）: ${n.name}\n") }
                else -> {
                    val type = when (pn.protocol) {
                        "shadowsocks" -> "ss"; "socks" -> "socks5"; else -> pn.protocol }
                    sb.append("${n.name} = $type, ${pn.server}, ${pn.port}")
                        .append(if (pn.uuid.isNotEmpty()) ", username=${pn.uuid}" else "")
                        .append(if (pn.password.isNotEmpty()) ", password=${pn.password}" else "")
                        .append(if (pn.method.isNotEmpty()) ", encrypt-method=${pn.method}" else "")
                        .append(if (pn.security == "tls") ", tls=true" else "")
                        .append(if (pn.sni.isNotEmpty()) ", sni=${pn.sni}" else "").append("\n")
                }
            }
        }
        sb.append("\n[Proxy Group]\n")
        groups.forEach { g ->
            if (g.name.any { it == ',' || it == '=' || it == '\n' }) {
                skipped++; sb.append("# 未导出（组名含逗号/等号）: ${g.name}\n")
                return@forEach
            }
            val t = when (g.type) { GroupType.URL_TEST, GroupType.SMART -> "url-test"
                GroupType.FALLBACK -> "fallback"; GroupType.LOAD_BALANCE -> "load-balance"
                else -> "select" }
            val members = g.members(nodes)
                .filter { m -> m.name.none { it == ',' || it == '=' || it == '\n' } }
                .joinToString(", ") { it.name }
            sb.append("${g.name} = $t${if (members.isNotEmpty()) ", $members" else ""}\n")
        }
        sb.append("\n[Rule]\n")
        rules.forEach { r ->
            if (r.type == RuleType.GEOSITE_CN) {
                skipped++
                sb.append("# 未导出（GEOSITE,CN Surge无对应规则类型）\n")
                return@forEach
            }
            val t = when (r.type) { RuleType.DOMAIN_SUFFIX -> "DOMAIN-SUFFIX"
                RuleType.DOMAIN_KEYWORD -> "DOMAIN-KEYWORD"; RuleType.IP_CIDR -> "IP-CIDR"
                RuleType.GEOIP_CN -> "GEOIP"; RuleType.GEOSITE_CN -> "GEOSITE" }
            val v = if (r.type == RuleType.GEOIP_CN) "CN" else r.value
            val a = r.group.ifBlank { r.action.name }
            sb.append("$t,$v,$a\n")
        }
        sb.append("FINAL,PROXY\n")
        return ExportResult(sb.toString(), skipped)
    }
}

/** 事件日志（本地持久化）：级别+时间+内容，警告筛选 */
object EventLog {
    enum class Level { INFO, STATE, WARN, ERROR }
    data class Event(val ts: Long, val level: Level, val msg: String) {
        fun serialize() = "$ts|${level.name}|${msg.replace("|", " ").replace("\n", " ")}"
    }
    fun parse(line: String): Event? {
        val p = line.split("|", limit = 3) // 级别|时间|内容; if (p.size != 3) return null
        return runCatching { Event(p[0].toLong(), Level.valueOf(p[1]), p[2]) }.getOrNull()
    }
    fun filter(events: List<Event>, warningsOnly: Boolean): List<Event> =
        if (warningsOnly) events.filter { it.level == Level.WARN || it.level == Level.ERROR }
        else events
    fun levelOf(msg: String): Level = when {
        msg.contains("失败") || msg.contains("错误") || msg.contains("未确认") -> Level.ERROR
        msg.contains("警告") || msg.contains("过期") || msg.contains("超时") -> Level.WARN
        msg.contains("已连接") || msg.contains("已断开") || msg.contains("切换") -> Level.STATE
        else -> Level.INFO }
}
