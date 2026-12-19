package com.jianbin.vpn

import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

/** 机场节点解析 + sing-box 配置生成 */
private const val MAX_HOP_INTERVAL_SEC = 86400
private const val DEFAULT_SHADOW_VERSION = 3
private const val MIN_SHADOW_VERSION = 1
private const val MAX_BANDWIDTH_MBPS = 100000

data class ProxyNode(
    val protocol: String, val name: String, val server: String, val port: Int,
    val uuid: String = "", val password: String = "", val method: String = "",
    val network: String = "tcp", val security: String = "", val sni: String = "",
    val host: String = "", val path: String = "", val flow: String = "",
    val publicKey: String = "", val shortId: String = "", val fingerprint: String = "chrome",
    val alterId: Int = 0, val raw: String = "",
    val obfs: String = "", val obfsPassword: String = "", val alpn: String = "",
    val insecure: Boolean = false, val congestion: String = "", val udpRelayMode: String = "",
    val upMbps: Int = 0, val downMbps: Int = 0, val serverPorts: String = "",
    val zeroRtt: Boolean = false, val plugin: String = "",
    val encryption: String = "", val pinSha256: String = "",
    val extraUnsupported: String = "",
    val hopIntervalSec: Int = 0, val packetEncoding: String = "",
    val disableSni: Boolean = false, val xhttpMode: String = "",
    val wsEarlyData: Int = 0, val wsEarlyDataHeader: String = "",
    val domainStrategy: String = "",
    val detourPassword: String = "", val shadowVersion: Int = 3, val xhttpExtra: String = ""
) {
    /** 大小写/空白归一：security=TLS、fp=Chrome、network=WS 等不能因大小写被当明文/未知降级 */
    fun normalized(): ProxyNode = copy(
        protocol = when (protocol.trim().lowercase()) {
            "socks5" -> "socks"; "ss" -> "shadowsocks"; "hy2" -> "hysteria2"; "shadow-tls" -> "shadowtls"
            else -> protocol.trim().lowercase() }, name = name.trim(),
        server = server.trim().trim('[', ']'),
        method = method.trim().lowercase(),
        network = network.trim().lowercase().let { if (it == "splithttp") "xhttp" else it },
        security = security.trim().lowercase(), sni = sni.trim().lowercase(),
        host = host.trim().lowercase(), flow = flow.trim().lowercase(),
        publicKey = publicKey.trim(), shortId = shortId.trim().lowercase(),
        fingerprint = fingerprint.trim().lowercase(), obfs = obfs.trim().lowercase(),
        alpn = alpn.split(",").map { it.trim().lowercase() }.filter { it.isNotEmpty() }.joinToString(","),
        congestion = congestion.trim().lowercase(), udpRelayMode = udpRelayMode.trim().lowercase(),
        serverPorts = serverPorts.trim(), plugin = plugin.trim(),
        encryption = encryption.trim().lowercase(), pinSha256 = pinSha256.trim(),
        packetEncoding = packetEncoding.trim().lowercase(),
        xhttpMode = xhttpMode.trim().lowercase(), xhttpExtra = xhttpExtra.trim(),
        wsEarlyDataHeader = wsEarlyDataHeader.trim(),
        domainStrategy = domainStrategy.trim().lowercase(),
        path = path.trim().let {
            if (network.trim().lowercase() == "grpc") it.removePrefix("/") else it })

    /** 连接前校验：不支持/脏数据必须明确报错，不能静默降级假装能连 */
    fun unsupportedReason(): String? {
        val n = normalized()
        if (n.extraUnsupported.isNotBlank()) return n.extraUnsupported
        if (n.plugin.isNotBlank()) return "SS plugin（${n.plugin}）暂不支持，这个节点连不上"
        if (n.encryption.isNotEmpty() && n.encryption != "none")
            return "节点 encryption（${n.encryption}）暂不支持，这个节点连不上"
        if (n.protocol == "socks" && n.security == "tls")
            return "SOCKS over TLS 暂不支持，这个节点连不上"
        if (n.protocol !in listOf("vless", "vmess", "trojan", "shadowsocks",
                "hysteria2", "tuic", "anytls", "socks", "http", "shadowtls"))
            return "协议 ${n.protocol.ifEmpty { "(空)" }} 暂不支持，这个节点连不上"
        if (n.server.isBlank() || n.port !in 1..65535) return "节点服务器/端口无效"
        if (n.server.any { it.isWhitespace() || it in "/\\@#?[]:" } && !DnsValidate.isIpv6(n.server))
            return "节点服务器地址格式无效：${n.server}"
        if (n.server.lowercase() in listOf("localhost", "0.0.0.0", "::", "::1") ||
            n.server.startsWith("127.")) return "节点服务器是本机回环地址，配置无效"
        val uuidRe = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
        when (n.protocol) {
            "vless", "vmess" -> if (!uuidRe.matches(n.uuid)) return "节点 UUID 格式无效"
            "tuic" -> {
                if (!uuidRe.matches(n.uuid)) return "节点 UUID 格式无效"
                if (n.password.isEmpty()) return "TUIC 节点密码为空"
            }
            "trojan", "shadowsocks", "hysteria2", "anytls", "shadowtls" ->
                if (n.password.isEmpty()) return "节点密码为空"
        }
        if (n.uuid.isNotEmpty() && n.uuid.replace("-", "").all { it == '0' }) return "节点 UUID 全零，配置无效"
        // security 取值白名单：未知值（如 tls2/REALITY拼错）必须拦截，不能当明文裸连
        val allowedSecurity = when (n.protocol) {
            "vless", "vmess" -> listOf("", "none", "tls", "reality")
            "trojan" -> listOf("", "tls", "reality")
            "hysteria2", "tuic", "anytls", "shadowtls" -> listOf("", "tls")
            "http" -> listOf("", "none", "tls")
            else -> listOf("", "none")
        }
        if (n.security !in allowedSecurity)
            return "节点 security（${n.security}）不支持/配置不完整，拒绝明文降级连接"
        if (n.protocol in listOf("trojan", "hysteria2", "tuic", "anytls", "shadowtls") && n.security == "none")
            return "${n.protocol} 必须走 TLS，这个节点配置不完整"
        if (n.protocol in listOf("vless", "vmess", "trojan")) {
            when (n.network) {
                "tcp", "ws", "grpc", "http", "h2", "httpupgrade", "quic", "xhttp", "" -> {}
                "kcp", "mkcp" -> return "kcp 传输层暂不支持，这个节点连不上"
                else -> return "未知传输层 ${n.network}，暂不支持"
            }
            // trojan 等协议 security="" 是隐含 TLS，不能误拦 quic（v3.1审查#11）
            val implicitTls = n.protocol in listOf("trojan", "hysteria2", "tuic", "anytls")
            if (n.network == "quic" && !implicitTls && n.security !in listOf("tls", "reality"))
                return "quic 传输层必须配 TLS，这个节点配置不完整"
            if (n.flow.isNotEmpty() && (n.network !in listOf("tcp", "") ||
                    n.security !in listOf("tls", "reality")))
                return "flow（${n.flow}）只能用于 TCP+TLS/Reality 节点"
            if (n.network in listOf("ws", "http", "h2", "httpupgrade", "xhttp") &&
                n.path.isNotEmpty() && !n.path.startsWith("/"))
                return "传输层 path 必须以 / 开头：${n.path}"
            if (n.path.any { it.isWhitespace() || it.code < 0x20 }) return "传输层 path 含空白/控制字符"
        }
        if (n.security == "reality") {
            val pbkOk = runCatching {
                var t = n.publicKey.replace("-", "+").replace("_", "/")
                while (t.length % 4 != 0) t += "="
                Base64.getDecoder().decode(t).size == 32
            }.getOrDefault(false)
            if (!pbkOk) return "Reality 公钥缺失/无效（须为 32 字节 base64url）"
            if (n.shortId.isNotEmpty() &&
                (n.shortId.length > 16 || n.shortId.length % 2 != 0 ||
                 !n.shortId.all { it in '0'..'9' || it in 'a'..'f' }))
                return "Reality shortId 格式无效（须为偶数位十六进制）"
            if (n.fingerprint.isEmpty() || n.fingerprint in listOf("none", "unsafe"))
                return "Reality 节点缺少 uTLS 指纹（fp 不能为 none/unsafe/空）"
            if (n.insecure) return "Reality 节点不能同时跳过证书校验（insecure），配置矛盾"
        }
        if (n.flow.isNotEmpty() && n.flow != "xtls-rprx-vision") return "flow（${n.flow}）不支持"
        if (n.flow.isNotEmpty() && n.protocol != "vless")
            return "flow 只能用于 VLESS 节点，这个节点配置矛盾"
        if (n.packetEncoding.isNotEmpty() && n.packetEncoding != "none") {
            if (n.protocol != "vless") return "packet-encoding 只能用于 VLESS 节点"
            if (n.packetEncoding !in listOf("xudp", "packetaddr"))
                return "packet-encoding（${n.packetEncoding}）不支持"
        }
        if (n.xhttpMode.isNotEmpty() &&
            n.xhttpMode !in listOf("auto", "packet-up", "stream-up", "stream-one"))
            return "xhttp mode（${n.xhttpMode}）不支持"
        if (n.xhttpExtra.isNotEmpty()) {
            if (n.network != "xhttp") return "xhttp extra 只能用于 xhttp 节点"
            XhttpExtra.validate(n.xhttpExtra)?.let { return it }
        }
        if (n.hopIntervalSec < 0 || n.hopIntervalSec > MAX_HOP_INTERVAL_SEC)
            return "Hysteria2 hop-interval 无效"
        if (n.wsEarlyData < 0) return "WS early data 无效"
        if (n.domainStrategy.isNotEmpty() && n.domainStrategy !in
            listOf("prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"))
            return "节点 ip-version/domain_strategy（${n.domainStrategy}）不支持"
        if (n.fingerprint.isNotEmpty() && n.fingerprint !in listOf(
                "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android",
                "random", "randomized", "unsafe", "none"))
            return "uTLS 指纹 ${n.fingerprint} 不支持"
        if (n.pinSha256.isNotEmpty() && DnsValidate.normalizePinSha256(n.pinSha256) == null)
            return "证书 pinSHA256 格式无效（须为 32 字节 base64 或 64 位十六进制）"
        if (n.sni.isNotEmpty() && !DnsValidate.isHostname(n.sni) && !DnsValidate.isIpLiteral(n.sni))
            return "节点 SNI 格式无效：${n.sni}"
        if (n.host.isNotEmpty() && n.host.split(",").any {
                val h = it.trim(); h.isEmpty() || (!DnsValidate.isHostname(h) && !DnsValidate.isIpLiteral(h)) })
            return "节点 Host 头格式无效：${n.host}"
        if (n.alpn.isNotEmpty() && n.alpn.split(",").any {
                !it.matches(Regex("^[a-z0-9][a-z0-9._/-]*[a-z0-9]$|^[a-z0-9]$")) })
            return "节点 ALPN 格式无效：${n.alpn}"
        if (n.alterId < 0 || n.alterId > 65535) return "VMess alterId 无效"
        if (n.protocol == "shadowsocks" && n.method.startsWith("2022-")) {
            val ok = runCatching {
                Base64.getDecoder().decode(n.password).size in listOf(16, 32)
            }.getOrDefault(false)
            if (!ok) return "SS2022 密码必须是 base64 密钥"
        }
        if (n.protocol == "shadowsocks" && n.method !in listOf(
                "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
                "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "none"))
            return "SS 加密方式 ${n.method} 不支持"
        if (n.protocol == "vmess" && n.method !in listOf(
                "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero", ""))
            return "VMess 加密方式 ${n.method} 不支持"
        if (n.protocol == "hysteria2") {
            if (n.obfs.isNotEmpty() && n.obfs != "salamander")
                return "Hysteria2 obfs ${n.obfs} 不支持"
            if (n.obfs == "salamander" && n.obfsPassword.isEmpty())
                return "Hysteria2 salamander obfs 缺少 obfs-password"
            if (n.upMbps !in 0..MAX_BANDWIDTH_MBPS ||
                n.downMbps !in 0..MAX_BANDWIDTH_MBPS)
                return "Hysteria2 带宽无效"
            if (n.serverPorts.isNotBlank()) {
                val bad = n.serverPorts.split(",").any { part ->
                    val seg = part.trim().split("-")
                    when (seg.size) {
                        1 -> seg[0].trim().toIntOrNull()?.let { it !in 1..65535 } ?: true
                        2 -> {
                            val a = seg[0].trim().toIntOrNull(); val b = seg[1].trim().toIntOrNull()
                            a == null || b == null || a !in 1..65535 || b !in 1..65535 || a > b
                        }
                        else -> true
                    }
                }
                if (bad) return "Hysteria2 端口跳跃范围格式无效：${n.serverPorts}"
            }
        }
        if (n.protocol == "shadowtls") {
            if (n.shadowVersion !in MIN_SHADOW_VERSION..DEFAULT_SHADOW_VERSION)
                return "ShadowTLS 版本 ${n.shadowVersion} 不支持"
            if (n.sni.isEmpty()) return "ShadowTLS 节点缺少 SNI（伪装域名）"
            if (n.method.isNotEmpty() && n.method !in listOf(
                    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                    "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
                    "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "none"))
                return "ShadowTLS 内层 SS 加密方式 ${n.method} 不支持"
            if (n.method.isNotEmpty() && n.detourPassword.isEmpty())
                return "ShadowTLS 节点缺少内层 SS 密码"
        }
        if (n.protocol == "tuic") {
            if (n.congestion !in listOf("bbr", "cubic", "new_reno", ""))
                return "TUIC 拥塞控制 ${n.congestion} 不支持"
            if (n.udpRelayMode !in listOf("native", "quic", ""))
                return "TUIC udp_relay_mode（${n.udpRelayMode}）不支持"
        }
        return null
    }

    /** 非阻断告警：IP 节点无 SNI 时证书按 IP 校验大概率失败，连接前明示（审查P2#12） */
    fun warningReason(): String? {
        val n = normalized()
        val tlsLike = n.protocol in listOf("trojan", "hysteria2", "tuic", "anytls") ||
            n.security in listOf("tls", "reality")
        return when {
            tlsLike && n.sni.isEmpty() && DnsValidate.isIpLiteral(n.server) && !n.insecure ->
                "节点是 IP 且未填 SNI，TLS 证书校验可能失败（建议补 sni）"
            n.security == "reality" && n.sni.isEmpty() ->
                "Reality 节点未填 SNI，握手可能被服务端拒绝（建议补 sni）"
            else -> null
        }
    }
}

data class DnsOptions(
    val plainDns: String? = null, val doh: String = "", val dot: String = "",
    val split: Boolean = true, val hosts: Map<String, String> = emptyMap()
)

/** DNS/主机名/pin 输入校验（纯函数，单测覆盖）：脏输入在保存/生成配置前拦截 */
object DnsValidate {
    fun isIpv4(s: String): Boolean = RuleEngine.ipToLong(s.trim()) != null
    fun isIpv6(s: String): Boolean {
        val v = s.trim()
        if (!v.contains(":") || v.contains("%") || v.contains(":::")) return false
        if (!v.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) return false
        val halves = v.split("::")
        if (halves.size > 2) return false
        fun groups(part: String): List<String> = if (part.isEmpty()) emptyList() else part.split(":")
        val all = groups(halves[0]) + if (halves.size == 2) groups(halves[1]) else emptyList()
        if (all.any { it.isEmpty() }) return false
        var count = 0
        for ((i, g) in all.withIndex()) {
            if (g.contains(".")) {
                if (i != all.lastIndex || !isIpv4(g)) return false
                count += 2
            } else {
                if (g.length > 4 || !g.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return false
                count += 1
            }
        }
        return if (halves.size == 2) count < 8 else count == 8
    }
    fun isIpLiteral(s: String): Boolean = isIpv4(s) || isIpv6(s)
    fun isHostname(s: String, allowUnderscore: Boolean = false): Boolean {
        val v = s.trim().removeSuffix(".")
        if (v.isEmpty() || v.length > 253 || v.contains("..")) return false
        if (isIpv4(v)) return false
        return v.split(".").all { label ->
            label.length in 1..63 && !label.startsWith("-") && !label.endsWith("-") &&
                label.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' ||
                    (allowUnderscore && it == '_') }
        }
    }
    /** 普通 DNS 列表（逗号分隔 IP）；合法返回 null */
    fun validatePlainDnsList(s: String): String? {
        val parts = s.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        if (parts.isEmpty()) return "DNS 不能为空，填 IP 如 1.1.1.1"
        for (p in parts) {
            if (!isIpLiteral(p)) return "普通 DNS 必须是 IP，不能填域名：$p"
            if (p in listOf("0.0.0.0", "::", "255.255.255.255")) return "DNS 地址无效：$p"
            val first = p.substringBefore(".").toIntOrNull()
            if (first != null && first in 224..239) return "DNS 不能是组播地址：$p"
        }
        return null
    }
    @Suppress("CyclomaticComplexMethod", "ReturnCount")
    fun validateDoh(s: String): String? {
        val v = s.trim()
        if (v.isEmpty()) return null
        if (!v.startsWith("https://") && !v.startsWith("quic://")) return "DoH 要以 https:// 或 quic:// 开头"
        if (v.any { it.isWhitespace() || it.code < 0x20 }) return "DoH 地址含空白/控制字符"
        val uri = runCatching { java.net.URI(v) }.getOrNull() ?: return "DoH 地址格式不对"
        val host = (uri.host ?: return "DoH 地址缺少主机名，如 https://cloudflare-dns.com/dns-query")
            .trim('[', ']')
        if (uri.userInfo != null) return "DoH 地址不能带用户名密码"
        if (uri.fragment != null) return "DoH 地址不能带 # 片段"
        if (uri.query != null) return "DoH 地址不能带 ? 查询参数"
        if (uri.port != -1 && uri.port !in 1..65535) return "DoH 端口无效"
        if (!isHostname(host) && !isIpLiteral(host)) return "DoH 主机名格式无效：$host"
        return null
    }
    fun validateDot(s: String): String? {
        var v = s.trim()
        if (v.isEmpty()) return null
        if (v.startsWith("tls://")) v = v.removePrefix("tls://")
        if (v.contains("/") || v.any { it.isWhitespace() || it.code < 0x20 })
            return "DoT 填域名，如 one.one.one.one（可带端口 :853）"
        val hp = ConfigParser.endpointHostPort(v)
        val host = hp?.first ?: v.trim('[', ']')
        if (v.contains(":") && hp == null && !isIpv6(host)) return "DoT 端口无效，如 one.one.one.one:853"
        if (!isHostname(host) && !isIpLiteral(host)) return "DoT 主机名格式无效：$host"
        return null
    }
    fun validateHostsEntry(domain: String, ip: String): String? = when {
        !isHostname(domain.removePrefix("*."), allowUnderscore = true) -> "映射域名格式不对：$domain"
        !isIpLiteral(ip.trim()) -> "映射 IP 格式不对：$ip"
        else -> null
    }
    /** pinSHA256 归一为 base64；64 位十六进制自动转换；无效返回 null */
    fun normalizePinSha256(s: String): String? {
        var v = s.trim()
        // 冒号分隔十六进制指纹（AA:BB:…共32字节）归一为连续 hex
        if (v.matches(Regex("^([0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2}$")))
            v = v.replace(":", "")
        if (v.matches(Regex("^[0-9a-fA-F]{64}$"))) {
            val bytes = ByteArray(32) { v.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
            return Base64.getEncoder().encodeToString(bytes)
        }
        return runCatching {
            var t = v.replace("-", "+").replace("_", "/")
            while (t.length % 4 != 0) t += "="
            val bytes = Base64.getDecoder().decode(t)
            if (bytes.size == 32) Base64.getEncoder().encodeToString(bytes) else null
        }.getOrNull()
    }
}


/** XHTTP extra（Xray 链接 extra= JSON / Clash xhttp-opts）→ sing-box-lx transport 字段。
 *  核心 libbox 含 with_xhttp 且支持下列字段（strings 实证）；downloadSettings 核心不支持，明确拦截不静默丢。 */
@Suppress("LargeClass", "CyclomaticComplexMethod", "ReturnCount",
    "LoopWithTooManyJumpStatements", "MagicNumber", "NestedBlockDepth")
object XhttpExtra {
    private val keyMap = mapOf(
        "headers" to "headers",
        "xPaddingBytes" to "x_padding_bytes", "x_padding_bytes" to "x_padding_bytes",
        "noGRPCHeader" to "no_grpc_header", "no_grpc_header" to "no_grpc_header",
        "scMaxEachPostBytes" to "sc_max_each_post_bytes",
        "sc_max_each_post_bytes" to "sc_max_each_post_bytes",
        "scMinPostsIntervalMs" to "sc_min_posts_interval_ms",
        "sc_min_posts_interval_ms" to "sc_min_posts_interval_ms",
        "scMaxBufferedPosts" to "sc_max_buffered_posts",
        "sc_max_buffered_posts" to "sc_max_buffered_posts",
        "scStreamUpServerSecs" to "sc_stream_up_server_secs",
        "sc_stream_up_server_secs" to "sc_stream_up_server_secs",
        "scMaxConcurrentPosts" to "sc_max_concurrent_posts",
        "sc_max_concurrent_posts" to "sc_max_concurrent_posts",
        "serverMaxHeaderBytes" to "server_max_header_bytes",
        "server_max_header_bytes" to "server_max_header_bytes",
        "noSSEHeader" to "no_sse_header", "no_sse_header" to "no_sse_header",
        "sessionPlacement" to "session_placement", "session_placement" to "session_placement",
        "sessionKey" to "session_key", "session_key" to "session_key",
        "seqPlacement" to "seq_placement", "seq_placement" to "seq_placement",
        "seqKey" to "seq_key", "seq_key" to "seq_key",
        "sessionTable" to "session_table", "session_table" to "session_table",
        "sessionLength" to "session_length", "session_length" to "session_length",
        "uplinkDataPlacement" to "uplink_data_placement",
        "uplink_data_placement" to "uplink_data_placement",
        "uplinkDataKey" to "uplink_data_key", "uplink_data_key" to "uplink_data_key",
        "uplinkChunkSize" to "uplink_chunk_size", "uplink_chunk_size" to "uplink_chunk_size",
        "uplinkHTTPMethod" to "uplink_http_method", "uplinkHttpMethod" to "uplink_http_method",
        "uplink_http_method" to "uplink_http_method",
        "xPaddingObfsMode" to "x_padding_obfs_mode", "x_padding_obfs_mode" to "x_padding_obfs_mode",
        "xPaddingPlacement" to "x_padding_placement", "x_padding_placement" to "x_padding_placement",
        "xPaddingKey" to "x_padding_key", "x_padding_key" to "x_padding_key",
        "xPaddingHeader" to "x_padding_header", "x_padding_header" to "x_padding_header",
        "xPaddingMethod" to "x_padding_method", "x_padding_method" to "x_padding_method",
        "xmux" to "xmux")
    private val xmuxMap = mapOf(
        "maxConcurrency" to "max_concurrency", "max_concurrency" to "max_concurrency",
        "maxConnections" to "max_connections", "max_connections" to "max_connections",
        "cMaxReuseTimes" to "c_max_reuse_times", "c_max_reuse_times" to "c_max_reuse_times",
        "hMaxRequestTimes" to "h_max_request_times", "h_max_request_times" to "h_max_request_times",
        "hMaxReusableSecs" to "h_max_reusable_secs", "h_max_reusable_secs" to "h_max_reusable_secs",
        "hKeepAlivePeriod" to "h_keep_alive_period", "h_keep_alive_period" to "h_keep_alive_period")

    /** Xray extra JSON → (sing-box JSON, 错误)；空输入返回 ("", null) */
    @Suppress("CyclomaticComplexMethod", "ReturnCount", "LoopWithTooManyJumpStatements", "MagicNumber")
    fun fromXrayJson(raw: String): Pair<String, String?> {
        if (raw.isBlank()) return "" to null
        val o = runCatching { JSONObject(raw) }.getOrNull()
            ?: return "" to "节点 xhttp extra 不是合法 JSON，这个节点连不上"
        return convert(o)
    }

    @Suppress("CyclomaticComplexMethod", "ReturnCount", "LoopWithTooManyJumpStatements", "MagicNumber")
    fun convert(o: JSONObject): Pair<String, String?> {
        val out = JSONObject()
        val keys = o.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            if (k in listOf("downloadSettings", "download_settings"))
                return "" to "节点 xhttp downloadSettings（独立下行）暂不支持，这个节点连不上"
            val dst = keyMap[k] ?: return "" to "节点 xhttp extra 参数 $k 暂不支持，这个节点连不上"
            val v = o.get(k)
            when (dst) {
                "headers" -> {
                    val h = v as? JSONObject
                        ?: return "" to "节点 xhttp headers 格式无效，这个节点连不上"
                    val ho = JSONObject(); val hk = h.keys()
                    while (hk.hasNext()) { val n = hk.next(); ho.put(n, h.get(n).toString()) }
                    out.put(dst, ho)
                }
                "xmux" -> {
                    val x = v as? JSONObject
                        ?: return "" to "节点 xhttp xmux 格式无效，这个节点连不上"
                    val xo = JSONObject(); val xk = x.keys()
                    while (xk.hasNext()) {
                        val n = xk.next()
                        val xd = xmuxMap[n]
                            ?: return "" to "节点 xhttp xmux 参数 $n 暂不支持，这个节点连不上"
                        xo.put(xd, x.get(n))
                    }
                    if (xo.has("max_concurrency") && xo.has("max_connections"))
                        return "" to "节点 xhttp xmux maxConcurrency 与 maxConnections 不能同时设置"
                    out.put(dst, xo)
                }
                else -> out.put(dst, v)
            }
        }
        val json = out.toString()
        validate(json)?.let { return "" to it }
        return json to null
    }

    /** Clash xhttp-opts.* 扁平键 → (sing-box JSON, 错误) */
    @Suppress("CyclomaticComplexMethod", "ReturnCount", "LoopWithTooManyJumpStatements", "MagicNumber")
    fun fromClash(m: Map<String, String>): Pair<String, String?> {
        val o = JSONObject(); var any = false
        for ((k, v) in m) {
            if (!k.startsWith("xhttp-opts.")) continue
            val sub = k.removePrefix("xhttp-opts.")
            if (sub in listOf("path", "host", "mode")) continue
            any = true
            when {
                sub == "extra" -> {
                    val (json, err) = fromXrayJson(v)
                    if (err != null) return "" to err
                    val eo = JSONObject(json); val ek = eo.keys()
                    while (ek.hasNext()) { val n = ek.next(); o.put(n, eo.get(n)) }
                }
                sub.startsWith("headers.") ->
                    o.optJSONObject("headers").also {
                        if (it == null) o.put("headers", JSONObject().put(sub.removePrefix("headers."), v))
                        else it.put(sub.removePrefix("headers."), v) }
                sub.startsWith("xmux.") -> {
                    val xo = o.optJSONObject("xmux") ?: JSONObject().also { o.put("xmux", it) }
                    xo.put(sub.removePrefix("xmux.").replace('-', '_'), v.toLongOrNull() ?: v)
                }
                else -> o.put(sub.replace('-', '_'), when {
                    v.equals("true", true) -> true
                    v.equals("false", true) -> false
                    else -> v.toLongOrNull() ?: v })
            }
        }
        if (!any) return "" to null
        // o 已是 snake_case，convert 的 keyMap 含 snake 键可直接过
        return convert(o)
    }

    /** 已转换 JSON 的取值校验；合法返回 null */
    @Suppress("CyclomaticComplexMethod", "ReturnCount", "LoopWithTooManyJumpStatements", "MagicNumber")
    fun validate(json: String): String? {
        val o = runCatching { JSONObject(json) }.getOrNull()
            ?: return "节点 xhttp extra 不是合法 JSON，这个节点连不上"
        val rangeKeys = listOf("x_padding_bytes", "sc_max_each_post_bytes",
            "sc_min_posts_interval_ms", "sc_max_buffered_posts", "sc_stream_up_server_secs",
            "session_length", "uplink_chunk_size")
        for (k in rangeKeys) if (o.has(k)) {
            val v = o.get(k).toString()
            val m = Regex("""^(\d+)(-(\d+))?$""").matchEntire(v)
                ?: return "节点 xhttp $k（$v）格式无效，须为数字或 min-max"
            val lo = m.groupValues[1].toLong(); val hi = m.groupValues[3].toLongOrNull() ?: lo
            if (hi < lo) return "节点 xhttp $k 范围无效（$v）"
        }
        val enums = mapOf(
            "session_placement" to listOf("path", "query", "header", "cookie"),
            "seq_placement" to listOf("path", "query", "header", "cookie"),
            "uplink_data_placement" to listOf("auto", "body", "header", "cookie"),
            "uplink_http_method" to listOf("GET", "POST", "PUT"),
            "x_padding_placement" to listOf("cookie", "header", "query", "queryInHeader"),
            "x_padding_method" to listOf("repeat-x", "tokenish"))
        for ((k, allowed) in enums) if (o.has(k) && o.get(k).toString() !in allowed)
            return "节点 xhttp $k（${o.get(k)}）不支持"
        return null
    }

    /** sing-box JSON → Xray extra JSON（分享链接导出往返） */
    @Suppress("CyclomaticComplexMethod", "ReturnCount", "LoopWithTooManyJumpStatements", "MagicNumber")
    fun toXrayJson(json: String): String {
        if (json.isBlank()) return ""
        val rev = keyMap.entries.associate { it.value to it.key }
        val xrev = xmuxMap.entries.associate { it.value to it.key }
        val o = runCatching { JSONObject(json) }.getOrNull() ?: return ""
        val out = JSONObject(); val keys = o.keys()
        while (keys.hasNext()) {
            val k = keys.next(); val v = o.get(k)
            if (k == "xmux" && v is JSONObject) {
                val xo = JSONObject(); val xk = v.keys()
                while (xk.hasNext()) { val n = xk.next(); xo.put(xrev[n] ?: n, v.get(n)) }
                out.put("xmux", xo)
            } else out.put(rev[k] ?: k, v)
        }
        return out.toString()
    }
}

@Suppress("LargeClass")
object ProtocolParser {
    /** URI 百分号解码：字面 + 保持原样（URLDecoder 是表单解码，会把密码/path 里的 + 变空格） */
    @Suppress("MagicNumber")
    private fun dec(s: String): String {
        if (!s.contains('%')) return s
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            val hex = if (c == '%' && i + 2 < s.length)
                s.substring(i + 1, i + 3).toIntOrNull(16) else null
            if (hex != null) { out.write(hex); i += 3 } else {
                out.write(c.toString().toByteArray(Charsets.UTF_8)); i++
            }
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }
    /** WS path 的 ?ed=NNN 早期数据拆出（sing-box max_early_data），其余 query 保留 */
    private fun splitWsEd(path: String): Pair<String, Int> {
        val q = path.substringAfter("?", "")
        if (q.isEmpty()) return path to 0
        var ed = 0
        val rest = q.split("&").filter { part ->
            val kv = part.split("=", limit = 2)
            if (kv[0].lowercase() == "ed") {
                ed = kv.getOrNull(1)?.toIntOrNull() ?: 0; false
            } else true
        }
        val base = path.substringBefore("?")
        return (if (rest.isEmpty()) base else base + "?" + rest.joinToString("&")) to ed
    }
    private fun ipVersionStrategy(v: String?): String = when (v?.trim()?.lowercase()) {
        "ipv4", "ipv4-only", "ipv4_only" -> "ipv4_only"
        "ipv6", "ipv6-only", "ipv6_only" -> "ipv6_only"
        "dual", "ipv4-prefer", "prefer_ipv4" -> "prefer_ipv4"
        "ipv6-prefer", "prefer_ipv6" -> "prefer_ipv6"
        else -> v?.trim()?.lowercase() ?: ""
    }
    private fun b64(s: String): String? = runCatching {
        var t = s.trim().replace("-", "+").replace("_", "/")
        while (t.length % 4 != 0) t += "="
        String(Base64.getMimeDecoder().decode(t))
    }.getOrNull()

    private fun boolVal(v: String?): Boolean =
        v?.trim()?.lowercase() in listOf("1", "true", "yes", "on")
    private fun leadingInt(v: String?): Int =
        v?.trim()?.takeWhile { it.isDigit() || it == '-' }?.toIntOrNull() ?: 0

    @Suppress("CyclomaticComplexMethod")
    fun parseLink(link: String): ProxyNode? {
        val s = link.trim()
        val lower = s.lowercase()
        val node = when {
            lower.startsWith("vless://") -> parseVlessTrojan(s, "vless")
            lower.startsWith("trojan://") -> parseVlessTrojan(s, "trojan")
            lower.startsWith("vmess://") -> parseVmess(s)
            lower.startsWith("ss://") -> parseSs(s)
            lower.startsWith("hysteria2://") || lower.startsWith("hy2://") -> parseHysteria2(s)
            lower.startsWith("tuic://") -> parseTuic(s)
            lower.startsWith("anytls://") -> parseAnyTls(s)
            lower.startsWith("shadowtls://") || lower.startsWith("shadow-tls://") -> parseShadowTls(s)
            lower.startsWith("socks5://") || lower.startsWith("socks://") ->
                parseSocksHttp(s, "socks")
            lower.startsWith("http://") || lower.startsWith("https://") ->
                parseSocksHttp(s, "http")
            else -> null
        }
        val n = node?.normalized() ?: return null
        // 备份导出保留的 unsupported 标记（query 参数）恢复，不让不支持节点变可连
        val marker = queryMap(s.substringBefore("#").substringAfter("?", ""))["qingfeng-unsupported"]
            ?.takeIf { it.isNotBlank() }
        return if (marker != null && n.extraUnsupported.isBlank())
            n.copy(extraUnsupported = marker) else n
    }

    private fun parseSocksHttp(s: String, proto: String): ProxyNode? {
        val body = s.substringAfter("://")
        val name = dec(body.substringAfter("#", "")).ifEmpty { proto.uppercase() }
        val main = body.substringBefore("#").substringBefore("?")
        val at = main.lastIndexOf('@')
        val credRaw = if (at > 0) main.substring(0, at) else ""
        val hostPort = if (at > 0) main.substring(at + 1) else main
        val hp = ConfigParser.endpointHostPort(hostPort.trimEnd('/')) ?: return null
        return ProxyNode(protocol = proto, name = name, server = hp.first, port = hp.second,
            uuid = dec(credRaw.substringBefore(":")),
            password = dec(credRaw.substringAfter(":", "")),
            security = if (s.lowercase().startsWith("https://")) "tls" else "", raw = s)
    }
    private fun parseVlessTrojan(s: String, proto: String): ProxyNode? {
        // proto://credential@host:port?query#name
        val body = s.substringAfter("://")
        val name = dec(body.substringAfter("#", "")).ifEmpty { proto }
        val main = body.substringBefore("#")
        // 凭据可含未编码 @：以最后一个 @ 为 userinfo/host 分隔（host 不含 @）
        val at = main.lastIndexOf('@')
        if (at <= 0) return null
        val cred = dec(main.substring(0, at))
        val hostPortQuery = main.substring(at + 1)
        if (cred.isEmpty() || hostPortQuery.isEmpty()) return null
        val query = hostPortQuery.substringAfter("?", "")
        val hostPort = hostPortQuery.substringBefore("?")
        val hp = ConfigParser.endpointHostPort(hostPort.trimEnd('/')) ?: return null
        val q = queryMap(query)
        val (wsPath, wsEd) = splitWsEd(q["path"] ?: q["servicename"] ?: "")
        return ProxyNode(
            protocol = proto, name = name, server = hp.first, port = hp.second,
            uuid = if (proto == "vless") cred else "", password = if (proto == "trojan") cred else "",
            network = q["type"] ?: "tcp",
            security = q["security"]?.lowercase() ?: if (proto == "trojan") "tls" else "",
            sni = q["sni"] ?: q["host"] ?: "", host = q["host"] ?: "",
            path = wsPath,
            flow = q["flow"] ?: "", publicKey = q["pbk"] ?: "", shortId = q["sid"] ?: "",
            fingerprint = q["fp"]?.lowercase() ?: "chrome", raw = s,
            alpn = q["alpn"] ?: "",
            insecure = boolVal(q["allowinsecure"]) || boolVal(q["insecure"]),
            encryption = q["encryption"] ?: "",
            pinSha256 = q["pinsha256"] ?: q["pcs"] ?: "",
            extraUnsupported = when {
                !q["ech"].isNullOrBlank() -> "节点 ECH 配置暂不支持，这个节点连不上"
                !q["pqv"].isNullOrBlank() -> "节点 Reality 后量子校验（pqv）暂不支持，这个节点连不上"
                XhttpExtra.fromXrayJson(q["extra"] ?: "").second != null ->
                    XhttpExtra.fromXrayJson(q["extra"] ?: "").second!!
                boolVal(q["udp-over-tcp"]) -> "节点 udp-over-tcp 暂不支持，这个节点连不上"
                else -> ""
            },
            packetEncoding = q["packet-encoding"] ?: q["packetencoding"] ?: "",
            disableSni = boolVal(q["disable-sni"]) || boolVal(q["disablesni"]),
            xhttpMode = q["mode"] ?: "", xhttpExtra = XhttpExtra.fromXrayJson(q["extra"] ?: "").first,
            wsEarlyData = wsEd,
            domainStrategy = ipVersionStrategy(q["ip-version"] ?: q["ipversion"])
        )
    }

    @Suppress("LongMethod", "CyclomaticComplexMethod")
    private fun parseVmess(s: String): ProxyNode? {
        val json = b64(s.substringAfter("://")) ?: return null
        return runCatching {
            val o = JSONObject(json)
            val tlsField = o.optString("tls").trim().lowercase()
            val secField = o.optString("security").trim().lowercase()
            // 未知 security/tls 不静默降明文：auto 是加密方式写法可忽略，
            // 其余未知值标记不支持（连接前明确报错）
            val unknownSec = when {
                secField.isNotEmpty() && secField !in
                    listOf("tls", "reality", "none", "auto") -> secField
                tlsField.isNotEmpty() && tlsField !in
                    listOf("tls", "reality", "none", "false") -> tlsField
                else -> ""
            }
            val aidRaw = o.optString("aid", "0").trim()
            val aid = aidRaw.toIntOrNull()
                ?: throw IllegalArgumentException("VMess aid 非数字：$aidRaw")
            val netField = o.optString("net").trim().lowercase()
            val typeField = o.optString("type").trim().lowercase()
            val transports = listOf("tcp", "ws", "grpc", "http", "h2",
                "httpupgrade", "quic", "xhttp", "splithttp", "kcp", "mkcp")
            val network = when {
                netField.isNotEmpty() -> netField
                typeField in transports -> typeField
                else -> "tcp"
            }
            val unknownType = typeField.isNotEmpty() && typeField != "none" &&
                typeField !in transports
            val (vmPath, vmEd) = splitWsEd(o.optString("path"))
            ProxyNode(
                protocol = "vmess", name = o.optString("ps", "vmess").ifEmpty { "vmess" },
                server = o.getString("add"), port = o.optString("port").trim().toInt(),
                uuid = o.getString("id"), alterId = aid,
                method = o.optString("scy", "auto").lowercase(),
                network = network,
                security = when {
                    secField in listOf("tls", "reality", "none") -> secField
                    tlsField == "tls" -> "tls"
                    tlsField == "reality" -> "reality"
                    else -> ""
                },
                sni = o.optString("sni", o.optString("host")), host = o.optString("host"),
                path = vmPath, raw = s, alpn = o.optString("alpn"),
                insecure = boolVal(o.optString("allowInsecure")) || boolVal(o.optString("insecure")),
                publicKey = o.optString("pbk"), shortId = o.optString("sid"),
                fingerprint = o.optString("fp", "chrome").lowercase(),
                encryption = o.optString("encryption"),
                pinSha256 = o.optString("pinSHA256"),
                extraUnsupported = when {
                    unknownSec.isNotEmpty() ->
                        "VMess security/tls（$unknownSec）不支持，拒绝明文降级连接"
                    unknownType -> "VMess type（$typeField）不支持，这个节点连不上"
                    XhttpExtra.fromXrayJson(o.optString("extra")).second != null ->
                        XhttpExtra.fromXrayJson(o.optString("extra")).second!!
                    o.optString("qingfengUnsupported").isNotBlank() ->
                        o.optString("qingfengUnsupported")
                    else -> ""
                },
                packetEncoding = o.optString("packetEncoding"),
                disableSni = boolVal(o.optString("disableSni")),
                xhttpMode = o.optString("mode"),
                xhttpExtra = XhttpExtra.fromXrayJson(o.optString("extra")).first,
                wsEarlyData = vmEd,
                domainStrategy = ipVersionStrategy(o.optString("ipVersion"))
            )
        }.getOrNull()
    }

    @Suppress("LongMethod", "CyclomaticComplexMethod", "ReturnCount")
    private fun parseSs(s: String): ProxyNode? {
        val body = s.substringAfter("://")
        val name = dec(body.substringAfter("#", "")).ifEmpty { "ss" }
        val main = body.substringBefore("#").substringBefore("?")
        val ssQuery = queryMap(body.substringBefore("#").substringAfter("?", ""))
        val plugin = ssQuery["plugin"] ?: ""
        val ssExtra = if (boolVal(ssQuery["udp-over-tcp"]) ||
            boolVal(ssQuery["udp_over_tcp"]))
            "节点 udp-over-tcp 暂不支持，这个节点连不上" else ""
        // SIP002: base64(method:password)@host:port ; legacy: base64(method:password@host:port)
        if (main.contains("@")) {
            val rawUser = main.substring(0, main.lastIndexOf('@'))
            // 明文 method:password（含冒号）不能拿去 base64 解码成乱码
            val userInfo = if (rawUser.contains(":") || rawUser.contains("%3A", ignoreCase = true))
                dec(rawUser) else b64(rawUser) ?: dec(rawUser)
            val hp = ConfigParser.endpointHostPort(
                main.substring(main.lastIndexOf('@') + 1).trimEnd('/')) ?: return null
            val method = userInfo.substringBefore(":"); val password = userInfo.substringAfter(":", "")
            if (method.isEmpty() || password.isEmpty()) return null
            return ProxyNode("shadowsocks", name, hp.first, hp.second,
                password = password, method = method, raw = s, plugin = plugin,
                extraUnsupported = ssExtra)
        }
        val decoded = b64(main) ?: return null
        if (!decoded.contains("@")) return null
        val cred = decoded.substring(0, decoded.lastIndexOf('@'))
        val hp = ConfigParser.endpointHostPort(
            decoded.substring(decoded.lastIndexOf('@') + 1)) ?: return null
        val method = cred.substringBefore(":"); val password = cred.substringAfter(":", "")
        if (method.isEmpty() || password.isEmpty()) return null
        return ProxyNode("shadowsocks", name, hp.first, hp.second,
            password = password, method = method, raw = s, plugin = plugin, extraUnsupported = ssExtra)
    }

    /** 查询参数键大小写归一（Security/FP/ServiceName 等），值保持原样解码 */
    private fun queryMap(q: String): Map<String, String> {
        // 键百分号解码+小写；重复键首个生效（不被后值覆盖改语义）；
        // 无 = 的键保留为空值（ech 等开关型参数不能静默丢）；_ 别名补 - 形式
        val out = linkedMapOf<String, String>()
        for (part in q.split("&")) {
            if (part.isEmpty()) continue
            val kv = part.split("=", limit = 2)
            val key = dec(kv[0]).trim().lowercase()
            if (key.isEmpty()) continue
            val value = if (kv.size == 2) dec(kv[1]) else ""
            if (key !in out) out[key] = value
            val alias = key.replace('_', '-')
            if (alias !in out) out[alias] = value
        }
        return out
    }

    private fun parseHysteria2(s: String): ProxyNode? {
        val body = s.substringAfter("://")
        val name = dec(body.substringAfter("#", "")).ifEmpty { "hysteria2" }
        val main = body.substringBefore("#")
        val at = main.lastIndexOf('@')
        if (at <= 0) return null
        val cred = dec(main.substring(0, at))
        val hpq = main.substring(at + 1)
        if (hpq.isEmpty()) return null
        // host:443,20000-30000 式端口跳跃写法：逗号后段并入 serverPorts
        val hostPart = hpq.substringBefore("?").trimEnd('/')
        val commaPorts = hostPart.substringAfter(",", "")
        val hp = ConfigParser.endpointHostPort(hostPart.substringBefore(",")) ?: return null
        val q = queryMap(hpq.substringAfter("?", ""))
        return ProxyNode("hysteria2", name, hp.first, hp.second, password = cred,
            sni = q["sni"] ?: "", obfs = q["obfs"] ?: "", obfsPassword = q["obfs-password"] ?: "",
            alpn = q["alpn"] ?: "h3", insecure = boolVal(q["insecure"]) || boolVal(q["allowinsecure"]), raw = s,
            upMbps = leadingInt(q["up"]), downMbps = leadingInt(q["down"]),
            serverPorts = q["ports"] ?: q["mport"] ?: commaPorts,
            pinSha256 = q["pinsha256"] ?: "",
            fingerprint = q["fp"]?.lowercase() ?: "chrome",
            hopIntervalSec = leadingInt(q["hop-interval"] ?: q["hop_interval"]),
            disableSni = boolVal(q["disable-sni"]),
            domainStrategy = ipVersionStrategy(q["ip-version"]))
    }
    @Suppress("LongMethod", "CyclomaticComplexMethod", "ReturnCount")
    private fun parseTuic(s: String): ProxyNode? {
        val body = s.substringAfter("://")
        val name = dec(body.substringAfter("#", "")).ifEmpty { "tuic" }
        val main = body.substringBefore("#")
        val at = main.lastIndexOf('@')
        if (at <= 0) return null
        val cred = main.substring(0, at)
        val hpq = main.substring(at + 1)
        if (hpq.isEmpty()) return null
        val hp = ConfigParser.endpointHostPort(hpq.substringBefore("?").trimEnd('/')) ?: return null
        val q = queryMap(hpq.substringAfter("?", ""))
        return ProxyNode("tuic", name, hp.first, hp.second,
            uuid = dec(cred.substringBefore(":")), password = dec(cred.substringAfter(":", "")),
            sni = q["sni"] ?: "", alpn = q["alpn"] ?: "h3",
            congestion = (q["congestion_control"] ?: q["congestion-controller"] ?: "bbr").lowercase(),
            udpRelayMode = (q["udp_relay_mode"] ?: q["udp-relay-mode"] ?: "native").lowercase(),
            insecure = boolVal(q["allow_insecure"]) || boolVal(q["insecure"]), raw = s,
            zeroRtt = boolVal(q["reduce_rtt"]) || boolVal(q["reduce-rtt"]),
            pinSha256 = q["pinsha256"] ?: "",
            fingerprint = q["fp"]?.lowercase() ?: "chrome",
            disableSni = boolVal(q["disable-sni"]) || boolVal(q["disable_sni"]),
            domainStrategy = ipVersionStrategy(q["ip-version"]))
    }

    private fun parseAnyTls(s: String): ProxyNode? {
        val body = s.substringAfter("://")
        val name = dec(body.substringAfter("#", "")).ifEmpty { "anytls" }
        val main = body.substringBefore("#")
        val at = main.lastIndexOf('@')
        if (at <= 0) return null
        val cred = dec(main.substring(0, at))
        val hpq = main.substring(at + 1)
        if (cred.isEmpty() || hpq.isEmpty()) return null
        val hp = ConfigParser.endpointHostPort(hpq.substringBefore("?").trimEnd('/')) ?: return null
        val q = queryMap(hpq.substringAfter("?", ""))
        return ProxyNode("anytls", name, hp.first, hp.second, password = cred,
            sni = q["sni"] ?: "", fingerprint = q["fp"]?.lowercase() ?: "chrome", alpn = q["alpn"] ?: "",
            insecure = boolVal(q["insecure"]) || boolVal(q["allowinsecure"]), raw = s,
            pinSha256 = q["pinsha256"] ?: "",
            extraUnsupported = if (!q["padding-scheme"].isNullOrBlank())
                "AnyTLS padding-scheme 暂不支持，这个节点连不上" else "",
            disableSni = boolVal(q["disable-sni"]),
            domainStrategy = ipVersionStrategy(q["ip-version"]))
    }

    @Suppress("ReturnCount")
    private fun parseShadowTls(s: String): ProxyNode? {
        val body = s.substringAfter("://")
        val name = dec(body.substringAfter("#", "")).ifEmpty { "shadowtls" }
        val main = body.substringBefore("#")
        val at = main.lastIndexOf('@')
        if (at <= 0) return null
        val cred = dec(main.substring(0, at))
        val hpq = main.substring(at + 1)
        val hp = ConfigParser.endpointHostPort(hpq.substringBefore("?").trimEnd('/')) ?: return null
        val q = queryMap(hpq.substringAfter("?", ""))
        return ProxyNode("shadowtls", name, hp.first, hp.second, password = cred,
            method = (q["ss-method"] ?: q["method"] ?: "").lowercase(),
            sni = q["sni"] ?: q["host"] ?: "", security = "tls",
            fingerprint = q["fp"]?.lowercase() ?: "chrome", alpn = q["alpn"] ?: "",
            insecure = boolVal(q["insecure"]) || boolVal(q["allowinsecure"]), raw = s,
            detourPassword = q["ss-password"] ?: q["sspassword"] ?: "",
            shadowVersion = q["version"]?.toIntOrNull() ?: 3,
            domainStrategy = ipVersionStrategy(q["ip-version"]))
    }
    private fun yamlBool(v: String?): Boolean =
        v?.trim()?.trim('"', '\'')?.lowercase() in listOf("true", "yes", "on", "1")
    private fun yamlBoolOrNull(v: String?): Boolean? = when (v?.trim()?.trim('"', '\'')?.lowercase()) {
        "true", "yes", "on", "1" -> true
        "false", "no", "off", "0" -> false
        else -> null
    }

    /** Clash YAML proxies 段精简解析（常见机场格式） */
    @Suppress("LongMethod", "CyclomaticComplexMethod", "NestedBlockDepth", "MaxLineLength")
    fun parseClashYaml(text: String): List<ProxyNode> {
        if (!text.contains("proxies:")) return emptyList()
        val out = mutableListOf<ProxyNode>()
        var cur: MutableMap<String, String>? = null
        fun flush() {
            val m = cur ?: return
            val type = (m["type"] ?: "").lowercase()
            if (type.isEmpty() && m["name"].isNullOrBlank()) return
            // 不支持的协议也保留占位节点，连接时明确报错，不静默丢弃/降级
            val proto = when (type) {
                "vless" -> "vless"; "vmess" -> "vmess"; "trojan" -> "trojan"
                "ss" -> "shadowsocks"; "hysteria2", "hy2" -> "hysteria2"
                "tuic" -> "tuic"; "anytls" -> "anytls"; "shadow-tls", "shadowtls" -> "shadowtls"
                "socks5", "socks" -> "socks"; "http" -> "http"; else -> type
            }
            val server = m["server"] ?: ""
            val port = m["port"]?.trim()?.toIntOrNull() ?: 0
            val tlsFlag = yamlBoolOrNull(m["tls"])
            val extra = when {
                !m["dialer-proxy"].isNullOrBlank() ->
                    "节点带 dialer-proxy 链式代理，暂不支持，这个节点连不上"
                yamlBool(m["smux.enabled"]) || yamlBool(m["multiplex.enabled"]) ->
                    "节点带 smux/multiplex 多路复用，暂不支持，这个节点连不上"
                yamlBool(m["ech-opts.enable"]) || !m["ech-opts.config"].isNullOrBlank() ->
                    "节点 ECH 配置暂不支持，这个节点连不上"
                yamlBool(m["udp-over-tcp"]) ->
                    "节点 udp-over-tcp 暂不支持，这个节点连不上"
                !m["padding-scheme"].isNullOrBlank() ->
                    "AnyTLS padding-scheme 暂不支持，这个节点连不上"
                yamlBoolOrNull(m["udp"]) == false ->
                    "节点 udp:false（禁用UDP）暂不支持，这个节点连不上"
                XhttpExtra.fromClash(m).second != null -> XhttpExtra.fromClash(m).second!!
                else -> ""
            }
            val (clashPath, clashEd) = splitWsEd(
                m["ws-opts.path"] ?: m["grpc-opts.grpc-service-name"]
                    ?: m["grpc-opts.servicename"]
                    ?: m["h2-opts.path"] ?: m["http-opts.path"]
                    ?: m["httpupgrade-opts.path"] ?: m["xhttp-opts.path"] ?: "")
            val isShadowPlugin = proto == "shadowsocks" &&
                (m["plugin"] ?: "").lowercase().contains("shadow")
            val effProto = if (isShadowPlugin) "shadowtls" else proto
            out.add(ProxyNode(
                protocol = effProto, name = m["name"]?.ifBlank { server } ?: server.ifBlank { proto },
                server = server, port = port,
                uuid = m["uuid"] ?: m["username"] ?: "",
                password = if (isShadowPlugin) (m["plugin-opts.password"] ?: "") else (m["password"] ?: ""),
                method = (m["cipher"] ?: "").lowercase(),
                network = (m["network"] ?: "tcp").lowercase(),
                security = when {
                    m.containsKey("reality-opts.public-key") -> "reality"
                    tlsFlag == false && proto in listOf("trojan", "hysteria2", "tuic", "anytls") -> "none"
                    tlsFlag == true || proto in listOf("trojan", "hysteria2", "tuic", "anytls") -> "tls"
                    else -> ""
                },
                sni = m["servername"] ?: m["sni"] ?: m["plugin-opts.host"]
                    ?: m["ws-opts.headers.host"] ?: "",
                host = m["ws-opts.headers.host"] ?: m["h2-opts.host"]
                    ?: m["httpupgrade-opts.host"] ?: m["xhttp-opts.host"] ?: "",
                path = clashPath,
                flow = (m["flow"] ?: "").lowercase(),
                publicKey = m["reality-opts.public-key"] ?: "",
                shortId = m["reality-opts.short-id"] ?: "",
                fingerprint = (m["client-fingerprint"] ?: m["fp"] ?: "chrome").lowercase(),
                alterId = (m["alterid"] ?: m["alter-id"])?.trim()?.toIntOrNull() ?: 0,
                obfs = (m["obfs"] ?: "").lowercase(), obfsPassword = m["obfs-password"] ?: "",
                alpn = (m["alpn"] ?: "").trim('[', ']')
                    .split(",").map { it.trim().trim('"', '\'') }.filter { it.isNotEmpty() }
                    .joinToString(","),
                insecure = yamlBool(m["skip-cert-verify"]),
                congestion = (m["congestion-controller"] ?: m["congestion-control"] ?: "").lowercase(),
                udpRelayMode = (m["udp-relay-mode"] ?: "").lowercase(),
                upMbps = leadingInt(m["up"]), downMbps = leadingInt(m["down"]),
                serverPorts = m["ports"] ?: m["mport"] ?: "",
                zeroRtt = yamlBool(m["reduce-rtt"]),
                // Clash SS plugin/plugin-opts 必须拦截，不能当普通 SS 裸连
                plugin = if (isShadowPlugin) "" else m["plugin"]?.takeIf { it.isNotBlank() }
                    ?: if (m.keys.any { it.startsWith("plugin-opts") }) "plugin-opts" else "",
                encryption = (m["encryption"] ?: "").lowercase(),
                // Clash fingerprint 是证书指纹 pin，client-fingerprint 才是 uTLS
                pinSha256 = m["pinsha256"] ?: m["pin-sha256"] ?: m["fingerprint"] ?: "",
                extraUnsupported = extra,
                hopIntervalSec = leadingInt(m["hop-interval"] ?: m["hop_interval"]),
                packetEncoding = (m["packet-encoding"] ?: "").lowercase(),
                disableSni = yamlBool(m["disable-sni"]),
                xhttpMode = (m["xhttp-opts.mode"] ?: m["mode"] ?: "").lowercase(),
                xhttpExtra = XhttpExtra.fromClash(m).first,
                wsEarlyData = clashEd.takeIf { it > 0 }
                    ?: leadingInt(m["ws-opts.max-early-data"]),
                wsEarlyDataHeader = m["ws-opts.early-data-header-name"] ?: "",
                domainStrategy = ipVersionStrategy(m["ip-version"]),
                detourPassword = if (isShadowPlugin) (m["password"] ?: "")
                    else (m["ss-password"] ?: ""),
                shadowVersion = (m["plugin-opts.version"] ?: m["version"])
                    ?.trim()?.toIntOrNull() ?: 3
            ).normalized())
        }
        var inProxies = false; var section = ""
        // section 栈：(全名, 缩进)。任意嵌套段都入栈，字段不污染顶层
        val sectionStack = mutableListOf<Pair<String, Int>>()
        // flow 风格 {a: 1, ws-opts: {path: /x, headers: {Host: h}}} 递归展开成 section.key
        // 引号内的逗号/冒号/括号不拆分（密码、节点名常含逗号）
        fun splitFlow(body: String): List<String> {
            var depth = 0; var start = 0; var quote: Char? = null
            val parts = mutableListOf<String>()
            for (i in body.indices) {
                val c = body[i]
                if (quote != null) { if (c == quote) quote = null; continue }
                when (c) {
                    '"', '\'' -> quote = c
                    '{', '[' -> depth++
                    '}', ']' -> depth--
                    ',' -> if (depth == 0) { parts.add(body.substring(start, i)); start = i + 1 }
                }
            }
            parts.add(body.substring(start))
            return parts
        }
        fun parseFlow(body: String, prefix: String, m: MutableMap<String, String>) {
            for (part in splitFlow(body)) {
                var depth = 0; var quote: Char? = null; var colon = -1
                for (i in part.indices) {
                    val c = part[i]
                    if (quote != null) { if (c == quote) quote = null; continue }
                    when (c) {
                        '"', '\'' -> quote = c
                        '{', '[' -> depth++
                        '}', ']' -> depth--
                        ':' -> if (depth == 0) { colon = i; break }
                    }
                }
                if (colon < 0) continue
                val k = part.substring(0, colon).trim().trim('"', '\'').lowercase()
                val v = part.substring(colon + 1).trim()
                when {
                    v.startsWith("{") && v.endsWith("}") ->
                        parseFlow(v.drop(1).dropLast(1), "$prefix$k.", m)
                    v.startsWith("[") && v.endsWith("]") ->
                        m[prefix + k] = splitFlow(v.drop(1).dropLast(1))
                            .joinToString(",") { unquote(it) }
                    else -> m[prefix + k] = unquote(v)
                }
            }
        }
        fun putKv(m: MutableMap<String, String>, key: String, rawVal: String, indent: Int) {
            val value = unquote(rawVal)
            while (sectionStack.isNotEmpty() && indent <= sectionStack.last().second)
                sectionStack.removeAt(sectionStack.lastIndex)
            val parent = sectionStack.lastOrNull()?.first ?: ""
            when {
                rawVal.startsWith("{") && rawVal.endsWith("}") ->
                    parseFlow(rawVal.drop(1).dropLast(1), if (parent.isEmpty()) "$key." else "$parent.$key.", m)
                rawVal.startsWith("[") && rawVal.endsWith("]") -> {
                    val joined = splitFlow(rawVal.drop(1).dropLast(1)).joinToString(",") { unquote(it) }
                    m[if (parent.isEmpty()) key else "$parent.$key"] = joined
                }
                value.isEmpty() -> {
                    // 任意嵌套段（ws-opts/plugin-opts/smux/headers/alpn…）都入栈
                    val full = if (parent.isEmpty()) key else "$parent.$key"
                    sectionStack.add(full to indent); section = full
                }
                parent.isNotEmpty() -> m["$parent.$key"] = value
                else -> { section = ""; m[key] = value }
            }
        }
        // 跨行 flow 节点（悦通 avatar 订阅：- {name:…, type: vless, …} 折成多行）
        // 先按花括号配平拼回一行，否则整条节点被丢弃、订阅识别为 0 个节点
        fun braceBalance(s: String): Int {
            var depth = 0; var quote: Char? = null
            for (c in s) {
                if (quote != null) { if (c == quote) quote = null; continue }
                when (c) {
                    '"', '\'' -> quote = c
                    '{' -> depth++
                    '}' -> depth--
                }
            }
            return depth
        }
        val mergedLines = mutableListOf<String>()
        var pendingFlow: StringBuilder? = null
        for (raw in text.lines()) {
            val pending = pendingFlow
            if (pending != null) {
                pending.append(' ').append(raw.trim())
                if (braceBalance(pending.toString()) <= 0) {
                    mergedLines.add(pending.toString()); pendingFlow = null
                }
                continue
            }
            if (raw.trim().startsWith("- {") && braceBalance(raw) > 0) {
                pendingFlow = StringBuilder(raw.trimEnd())
            } else mergedLines.add(raw)
        }
        pendingFlow?.let { mergedLines.add(it.toString()) }
        for (rawLine in mergedLines) {
            val line = rawLine.trimEnd()
            if (line.matches(Regex("^proxies:\\s*$"))) { inProxies = true; continue }
            if (inProxies && line.matches(Regex("^[a-zA-Z-]+:.*")) && !line.startsWith(" ") && !line.startsWith("-")) break
            if (!inProxies) continue
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val indent = line.length - line.trimStart().length
            if (trimmed.startsWith("- {") && trimmed.endsWith("}")) {
                flush(); cur = mutableMapOf(); section = ""; sectionStack.clear()
                parseFlow(trimmed.removePrefix("- {").removeSuffix("}"), "", cur!!)
                flush(); cur = null; continue
            }
            if (trimmed == "-" || trimmed.startsWith("- ")) {
                val rest = trimmed.removePrefix("-").trim()
                val kv = Regex("^([\\w-]+):\\s*(.*)$").find(rest)
                // 列表项：可能是新节点（- name:/- type:/- server:…），也可能是 alpn 等子列表
                val isNodeStart = kv != null && kv.groupValues[1].lowercase() in
                    listOf("name", "type", "server", "port", "uuid", "password", "cipher")
                if (trimmed == "-" || isNodeStart) {
                    flush(); cur = mutableMapOf(); section = ""; sectionStack.clear()
                    if (kv != null) putKv(cur!!, kv.groupValues[1].lowercase(), kv.groupValues[2].trim(), indent + 2)
                    continue
                }
                val m = cur ?: continue
                if (section == "alpn" || sectionStack.lastOrNull()?.first == "alpn") {
                    m["alpn"] = ((m["alpn"] ?: "") + "," + unquote(rest)).trim(',')
                } else if (sectionStack.isNotEmpty()) {
                    val sec = sectionStack.last().first
                    m[sec] = ((m[sec] ?: "") + "," + unquote(rest)).trim(',')
                }
                continue
            }
            val m = cur ?: continue
            val kv = Regex("^([\\w-]+):\\s*(.*)$").find(trimmed) ?: continue
            putKv(m, kv.groupValues[1].lowercase(), kv.groupValues[2].trim(), indent)
        }
        flush()
        return out
    }
    private fun unquote(s: String): String {
        val t = s.trim()
        // 引号包裹的值原样保留（密码/名字里的 " #" 不能当注释截断）
        if (t.length >= 2 && (t.first() == '"' || t.first() == '\'') && t.last() == t.first())
            return t.substring(1, t.length - 1)
        return t.substringBefore(" #").trim().trim('"', '\'')
    }

    /** Clash proxy-groups 解析：name/type/proxies成员（块式+flow式，字段顺序任意） */
    @Suppress("MagicNumber", "CyclomaticComplexMethod", "NestedBlockDepth")
    fun parseClashGroups(text: String): List<PolicyGroup> {
        if (!text.contains("proxy-groups:")) return emptyList()
        val out = mutableListOf<PolicyGroup>()
        var inGroups = false; var name = ""; var type = ""; var testUrl = ""
        var members = mutableListOf<String>()
        var inMembers = false; var started = false
        fun flush() {
            if (started && name.isNotBlank() && name.length <= 128) {
                val gt = when (type.lowercase()) {
                    "url-test" -> GroupType.URL_TEST
                    "fallback" -> GroupType.FALLBACK
                    "load-balance" -> GroupType.LOAD_BALANCE
                    else -> GroupType.SELECT
                }
                out.add(PolicyGroup(name, gt,
                    members.filter { it.length <= 128 }.distinct(),
                    testUrl.ifBlank { "https://www.gstatic.com/generate_204" }))
            }
            name = ""; type = ""; testUrl = ""; members = mutableListOf()
            inMembers = false; started = false
        }
        fun applyKv(key: String, value: String) {
            when (key.lowercase()) {
                "name" -> { name = unquote(value); inMembers = false }
                "type" -> { type = unquote(value); inMembers = false }
                "url" -> { testUrl = unquote(value); inMembers = false }
                "proxies" -> {
                    val rest = value.trim()
                    if (rest.startsWith("[")) {
                        members.addAll(rest.trim('[', ']').split(",")
                            .map { unquote(it) }.filter { it.isNotBlank() })
                        inMembers = false
                    } else inMembers = true
                }
                else -> inMembers = false
            }
        }
        for (rawLine in text.lines()) {
            val line = rawLine.trimEnd()
            if (line.matches(Regex("^proxy-groups:\\s*$"))) { inGroups = true; continue }
            if (inGroups && line.matches(Regex("^[a-zA-Z-]+:.*")) && !line.startsWith(" ") && !line.startsWith("-")) break
            if (!inGroups) continue
            val t = line.trim()
            if (t.isEmpty() || t.startsWith("#")) continue
            when {
                t.startsWith("- {") && t.endsWith("}") -> {
                    flush(); started = true
                    val body = t.removePrefix("- {").removeSuffix("}")
                    // flow 组：proxies: [A, B] 含逗号，按顶层逗号粗拆后逐段识别
                    var depth = 0; var start = 0; val parts = mutableListOf<String>()
                    for (i in body.indices) {
                        when (body[i]) { '[', '{' -> depth++; ']', '}' -> depth--
                            ',' -> if (depth == 0) { parts.add(body.substring(start, i)); start = i + 1 } }
                    }
                    parts.add(body.substring(start))
                    for (part in parts) {
                        val kv = part.split(":", limit = 2)
                        if (kv.size == 2) applyKv(kv[0].trim(), kv[1].trim())
                    }
                    flush()
                }
                t == "-" || (t.startsWith("- ") &&
                    Regex("^-\\s+([\\w-]+):").find(t)?.groupValues?.get(1)?.lowercase() in
                        listOf("name", "type", "proxies", "url")) -> {
                    flush(); started = true
                    val rest = t.removePrefix("-").trim()
                    val kv = Regex("^([\\w-]+):\\s*(.*)$").find(rest)
                    if (kv != null) applyKv(kv.groupValues[1], kv.groupValues[2])
                }
                inMembers && t.startsWith("- ") -> members.add(unquote(t.removePrefix("- ")))
                else -> {
                    val kv = Regex("^([\\w-]+):\\s*(.*)$").find(t)
                    if (kv != null && started) applyKv(kv.groupValues[1], kv.groupValues[2])
                }
            }
        }
        flush()
        // 嵌套组展开：节点选择->[自动选择,DIRECT]，自动选择->[节点...]。
        // 不展开的话成员全是组名、resolve 找不到节点，组等于空的。
        val byName = out.associateBy { it.name }
        fun expand(members: List<String>, seen: Set<String>): List<String> =
            members.flatMap { m ->
                when {
                    m in seen -> emptyList()
                    byName.containsKey(m) -> expand(byName[m]!!.memberNames, seen + m)
                    m.uppercase() in listOf("DIRECT", "REJECT", "PASS", "COMPATIBLE") -> emptyList()
                    else -> listOf(m)
                }
            }.distinct()
        return out.map { it.copy(memberNames = expand(it.memberNames, setOf(it.name))) }
    }

    /** 订阅文本 -> 机场节点列表（链接行 / base64链接 / Clash YAML） */
    @Suppress("ReturnCount", "ComplexCondition", "MaxLineLength")
    fun parseSubscription(text: String): List<ProxyNode> {
        val clash = parseClashYaml(text)
        var body = text.trim()
        if (!body.contains("://")) b64(body)?.let { if (it.contains("://")) body = it }
        // 离线导入容错：链接常夹在聊天文字/编号/Markdown 里，不要求整行就是链接。
        // http(s) 只认带 @ 的代理链接，避免把订阅 URL 误当节点（订阅走在线拉取）。
        val embedded = Regex(
            "(?i)(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|anytls|shadowtls|" +
                "shadow-tls|socks5|socks)://[^\\s\"'<>]+|" +
                "https?://[^\\s\"'<>]*@[^\\s\"'<>]+"
        ).findAll(body).map { m ->
            m.value.trimEnd(')', ']', '}', '。', '，', ',', ';', '；', '"', '\'')
        }
        val links = (body.lines().map { it.trim() } + embedded)
            .mapNotNull { parseLink(it) }
            .distinctBy { "${it.protocol}|${it.server}|${it.port}|${it.uuid}|${it.password}|${it.name}" }
        if (clash.isEmpty() && links.isNotEmpty()) return links
        if (clash.isEmpty()) {
            // 整段 base64 订阅内容（粘贴/剪贴板离线导入）：解出后再解析一层
            val decoded = b64(body.replace("\\s".toRegex(), ""))
            if (decoded != null && decoded != body &&
                (decoded.contains("://") || decoded.contains("proxies:")))
                return parseSubscription(decoded)
            return links
        }
        val seen = clash.map { "${it.protocol}|${it.server}|${it.port}|${it.name}" }
            .toMutableSet()
        return clash + links.filter {
            seen.add("${it.protocol}|${it.server}|${it.port}|${it.name}") }
    }
}

fun ProxyNode.toJson(): String {
    val n = normalized()
    return JSONObject()
    .put("protocol", n.protocol).put("name", n.name).put("server", n.server).put("port", n.port)
    .put("uuid", n.uuid).put("password", n.password).put("method", n.method).put("network", n.network)
    .put("security", n.security).put("sni", n.sni).put("host", n.host).put("path", n.path)
    .put("flow", n.flow).put("publicKey", n.publicKey).put("shortId", n.shortId)
    .put("fingerprint", n.fingerprint).put("alterId", n.alterId).put("raw", n.raw)
    .put("obfs", n.obfs).put("obfsPassword", n.obfsPassword).put("alpn", n.alpn)
    .put("insecure", n.insecure).put("congestion", n.congestion).put("udpRelayMode", n.udpRelayMode)
    .put("upMbps", n.upMbps).put("downMbps", n.downMbps).put("serverPorts", n.serverPorts)
    .put("zeroRtt", n.zeroRtt).put("plugin", n.plugin)
    .put("encryption", n.encryption).put("pinSha256", n.pinSha256)
    .put("extraUnsupported", n.extraUnsupported)
    .put("hopIntervalSec", n.hopIntervalSec).put("packetEncoding", n.packetEncoding)
    .put("disableSni", n.disableSni).put("xhttpMode", n.xhttpMode)
    .put("wsEarlyData", n.wsEarlyData).put("wsEarlyDataHeader", n.wsEarlyDataHeader)
    .put("domainStrategy", n.domainStrategy)
    .put("detourPassword", n.detourPassword).put("shadowVersion", n.shadowVersion)
    .put("xhttpExtra", n.xhttpExtra).toString()
}

fun proxyNodeFromJson(s: String): ProxyNode? = runCatching {
    val o = JSONObject(s)
    ProxyNode(o.getString("protocol"), o.optString("name"), o.getString("server"), o.getInt("port"),
        o.optString("uuid"), o.optString("password"), o.optString("method"), o.optString("network", "tcp"),
        o.optString("security"), o.optString("sni"), o.optString("host"), o.optString("path"),
        o.optString("flow"), o.optString("publicKey"), o.optString("shortId"),
        o.optString("fingerprint", "chrome"), o.optInt("alterId"), o.optString("raw"),
        o.optString("obfs"), o.optString("obfsPassword"), o.optString("alpn"),
        o.optBoolean("insecure"), o.optString("congestion"), o.optString("udpRelayMode"),
        o.optInt("upMbps"), o.optInt("downMbps"), o.optString("serverPorts"), o.optBoolean("zeroRtt"),
        o.optString("plugin"), o.optString("encryption"), o.optString("pinSha256"),
        o.optString("extraUnsupported"), o.optInt("hopIntervalSec"),
        o.optString("packetEncoding"), o.optBoolean("disableSni"),
        o.optString("xhttpMode"), o.optInt("wsEarlyData"),
        o.optString("wsEarlyDataHeader"), o.optString("domainStrategy"),
        o.optString("detourPassword"), o.optInt("shadowVersion", DEFAULT_SHADOW_VERSION),
        o.optString("xhttpExtra")).normalized()
}.getOrNull()


/** 备份导出文本：WireGuard导出配置块，机场节点导出原始链接（可再导入） */
fun NodeConfig.exportText(): String =
    if (protocol == "wireguard")
        if (configText.trimStart().startsWith("#")) configText else "# $name\n$configText"
    else proxyNodeFromJson(configText)?.let { pn ->
        // 不支持节点导出必须保留标记，导入后仍明确报错、不变可连裸连
        if (pn.extraUnsupported.isNotBlank() && pn.raw.isNotBlank()) {
            val marker = java.util.Base64.getEncoder().encodeToString(
                pn.extraUnsupported.toByteArray(Charsets.UTF_8))
            "#QINGFENG-UNSUPPORTED $marker\n" + pn.raw
        } else pn.raw.takeIf { it.isNotBlank() }
            ?: pn.toLink().ifBlank { "# 未导出（不支持协议）: ${pn.name}" }
    } ?: "# $name\n$configText"

/** 由节点字段生成分享链接（Clash 导入的节点没有原始链接，备份靠它恢复） */
fun ProxyNode.toLink(): String {
    val n = normalized()
    return n.toLinkNormalized()
}

@Suppress("LongMethod", "CyclomaticComplexMethod")
private fun ProxyNode.toLinkNormalized(): String {
    fun enc(v: String) = java.net.URLEncoder.encode(v, "UTF-8").replace("+", "%20")
    val serverHost = if (server.contains(":")) "[$server]" else server
    val frag = "#" + enc(name)
    fun query(pairs: List<Pair<String, String>>): String {
        val all = pairs + ("qingfeng-unsupported" to extraUnsupported)
        val q = all.filter { it.second.isNotEmpty() }
            .joinToString("&") { "${it.first}=${enc(it.second)}" }
        return if (q.isEmpty()) "" else "?$q"
    }
    val wsPathOut = if (wsEarlyData > 0 && network == "ws")
        path + (if (path.contains("?")) "&" else "?") + "ed=" + wsEarlyData else path
    return when (protocol) {
        "vless" -> "vless://$uuid@$serverHost:$port" + query(listOf(
            "security" to security, "sni" to sni, "host" to this.host, "path" to wsPathOut,
            "type" to network, "flow" to flow, "pbk" to publicKey, "sid" to shortId,
            "fp" to fingerprint, "alpn" to alpn, "encryption" to encryption,
            "pinSHA256" to pinSha256, "packet-encoding" to packetEncoding,
            "mode" to xhttpMode, "extra" to XhttpExtra.toXrayJson(xhttpExtra),
            "disable-sni" to if (disableSni) "1" else "",
            "ip-version" to domainStrategy,
            "allowInsecure" to if (insecure) "1" else "")) + frag
        "trojan" -> "trojan://${enc(password)}@$serverHost:$port" + query(listOf(
            "security" to security, "sni" to sni, "host" to this.host, "path" to wsPathOut,
            "type" to network, "flow" to flow, "pbk" to publicKey, "sid" to shortId,
            "fp" to fingerprint, "alpn" to alpn, "pinSHA256" to pinSha256,
            "mode" to xhttpMode, "extra" to XhttpExtra.toXrayJson(xhttpExtra),
            "disable-sni" to if (disableSni) "1" else "",
            "ip-version" to domainStrategy,
            "allowInsecure" to if (insecure) "1" else "")) + frag
        "vmess" -> {
            val o = JSONObject().put("v", "2").put("ps", name).put("add", server)
                .put("port", port.toString()).put("id", uuid).put("aid", alterId.toString())
                .put("scy", method.ifEmpty { "auto" }).put("net", network).put("host", this.host)
                .put("path", wsPathOut).put("tls", if (security == "tls") "tls" else "")
                .put("security", security).put("pbk", publicKey).put("sid", shortId)
                .put("fp", fingerprint).put("encryption", encryption)
                .put("pinSHA256", pinSha256)
                .put("sni", sni).put("alpn", alpn)
                .put("qingfengUnsupported", extraUnsupported)
                .put("packetEncoding", packetEncoding)
                .put("disableSni", if (disableSni) "1" else "")
                .put("mode", xhttpMode).put("extra", XhttpExtra.toXrayJson(xhttpExtra))
                .put("ipVersion", domainStrategy)
                .put("allowInsecure", if (insecure) "1" else "0")
            "vmess://" + Base64.getEncoder().encodeToString(o.toString().toByteArray())
        }
        "shadowsocks" -> {
            val ui = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("$method:$password".toByteArray())
            "ss://$ui@$serverHost:$port" +
                query(listOf("plugin" to plugin)) + frag
        }
        "hysteria2" -> "hysteria2://${enc(password)}@$serverHost:$port" + query(listOf(
            "sni" to sni, "obfs" to obfs, "obfs-password" to obfsPassword, "alpn" to alpn,
            "insecure" to if (insecure) "1" else "",
            "up" to if (upMbps > 0) upMbps.toString() else "",
            "down" to if (downMbps > 0) downMbps.toString() else "",
            "pinSHA256" to pinSha256, "fp" to fingerprint,
            "hop-interval" to if (hopIntervalSec > 0) hopIntervalSec.toString() else "",
            "disable-sni" to if (disableSni) "1" else "",
            "ip-version" to domainStrategy,
            "ports" to serverPorts)) + frag
        "tuic" -> "tuic://$uuid:${enc(password)}@$serverHost:$port" + query(listOf(
            "sni" to sni, "alpn" to alpn, "congestion_control" to congestion,
            "udp_relay_mode" to udpRelayMode,
            "allow_insecure" to if (insecure) "1" else "",
            "pinSHA256" to pinSha256, "fp" to fingerprint,
            "disable-sni" to if (disableSni) "1" else "",
            "ip-version" to domainStrategy,
            "reduce_rtt" to if (zeroRtt) "1" else "")) + frag
        "anytls" -> "anytls://${enc(password)}@$serverHost:$port" + query(listOf(
            "sni" to sni, "fp" to fingerprint, "alpn" to alpn,
            "pinSHA256" to pinSha256,
            "disable-sni" to if (disableSni) "1" else "",
            "ip-version" to domainStrategy,
            "insecure" to if (insecure) "1" else "")) + frag
        "shadowtls" -> "shadowtls://${enc(password)}@$serverHost:$port" + query(listOf(
            "sni" to sni, "version" to shadowVersion.toString(), "ss-method" to method,
            "ss-password" to detourPassword, "fp" to fingerprint, "alpn" to alpn,
            "insecure" to if (insecure) "1" else "")) + frag
        "socks", "http" -> {
            val scheme = when {
                protocol == "socks" -> "socks5"
                security == "tls" -> "https"
                else -> "http" }
            val cred = when {
                uuid.isEmpty() && password.isEmpty() -> ""
                password.isEmpty() -> enc(uuid) + "@"
                else -> enc(uuid) + ":" + enc(password) + "@" }
            "$scheme://$cred$serverHost:$port" + query(emptyList()) + frag
        }
        else -> raw
    }
}


/**
 * sing-box 配置生成：全部机场协议单核心（VLESS/VMess/Trojan/SS/HY2/TUIC/AnyTLS）。
 * 旧版 Xray+sing-box 双 gomobile 核心共存时 go.Seq 只能加载一个 native 库，
 * Xray 的 libgojni 永不加载、核心起不来，故移除 Xray 统一 sing-box。
 */
object SingBoxConfig {
    val PRESET_PROXY_DOMAINS = listOf(
        "youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "google.com",
        "gstatic.com", "googleapis.com", "googleusercontent.com", "gmail.com",
        "x.com", "twitter.com", "twimg.com", "telegram.org", "t.me", "telegram.me",
        "instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net",
        "github.com", "githubusercontent.com", "github.io", "wikipedia.org",
        "openai.com", "chatgpt.com", "claude.ai", "anthropic.com", "netflix.com",
        "spotify.com", "discord.com", "reddit.com", "whatsapp.com", "signal.org")
    const val MIXED_PORT = 18080
    const val LAN_PORT = 18081
    val AD_DOMAINS = listOf(
        "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "adservice.google.com", "ads.yahoo.com", "amazon-adsystem.com",
        "adsrvr.org", "adnxs.com", "criteo.com", "taboola.com", "outbrain.com",
        "scorecardresearch.com", "quantserve.com", "moatads.com", "adsafeprotected.com",
        "serving-sys.com", "adform.net", "smartadserver.com", "pubmatic.com",
        "rubiconproject.com", "openx.net", "casalemedia.com", "33across.com",
        "bidswitch.net", "gumgum.com", "indexexchange.com", "sharethrough.com",
        "teads.tv", "spotxchange.com", "springserve.com", "connatix.com",
        "pangle.io", "ads.tiktok.com", "business-api.tiktok.com",
        "graph.facebook.com", "an.facebook.com", "ads-api.twitter.com",
        "advertising.twitter.com", "ads.linkedin.com", "ads.pinterest.com",
        "bat.bing.com", "ads.microsoft.com", "app-measurement.com",
        "ads.mopub.com", "inmobi.com", "applovin.com", "unityads.unity3d.com",
        "vungle.com", "chartboost.com", "adcolony.com", "ironsrc.com",
        "startappservice.com", "flurry.com", "madvertise.com", "smaato.net")
    fun proxyTag(n: ProxyNode, wg: Boolean): String =
        if (!wg && n.protocol == "shadowtls" && n.method.isNotEmpty()) "proxy-ss" else "proxy"
    /** WireGuard 配置文本 -> sing-box endpoint（流量先过 sing-box 嗅探域名规则，
     *  再进 WG 出口；强制代理/拒绝/去广告真生效） */
    @Suppress("ReturnCount", "CyclomaticComplexMethod")
    fun wgEndpoint(configText: String): JSONObject? {
        fun field(section: String, key: String): String? {
            var inSec = false
            for (line in configText.lines()) {
                val t = line.trim()
                if (t.startsWith("[")) { inSec = t.equals("[$section]", true); continue }
                if (inSec && t.substringBefore("=").trim().equals(key, true))
                    return t.substringAfter("=", "").trim()
            }
            return null
        }
        val priv = field("Interface", "PrivateKey") ?: return null
        val addr = field("Interface", "Address") ?: return null
        val pub = field("Peer", "PublicKey") ?: return null
        val endpoint = field("Peer", "Endpoint") ?: return null
        val hp = ConfigParser.endpointHostPort(endpoint) ?: return null
        val peer = JSONObject().put("address", hp.first).put("port", hp.second)
            .put("public_key", pub)
            .put("allowed_ips", JSONArray().put("0.0.0.0/0").put("::/0"))
        field("Peer", "PresharedKey")?.takeIf { it.isNotEmpty() }
            ?.let { peer.put("pre_shared_key", it) }
        field("Peer", "PersistentKeepalive")?.toIntOrNull()
            ?.let { peer.put("persistent_keepalive_interval", it) }
        val ep = JSONObject().put("type", "wireguard").put("tag", "proxy")
            .put("private_key", priv)
            .put("address", JSONArray(addr.split(",").map { it.trim() }
                .filter { it.isNotEmpty() }))
            .put("peers", JSONArray().put(peer))
        field("Interface", "MTU")?.toIntOrNull()?.let { ep.put("mtu", it) }
        return ep
    }
    const val CLASH_PORT = 19090
    const val TUN_MTU = 1500
    const val LEGACY_TUN_MTU = 1400
    private const val DNS_PORT = 53
    private const val IP_VERSION_6 = 6
    // 配置生成长函数为存量形态（原在 detekt baseline，签名加凭据参数后豁免失效）
    @Suppress("LongParameterList", "LongMethod", "CyclomaticComplexMethod")
    fun build(
        n: ProxyNode, mode: ProxyMode, custom: List<ProxyRule>,
        dnsOpt: DnsOptions = DnsOptions(),
        groupOutbounds: Map<String, ProxyNode> = emptyMap(),
        ruleSetDir: String? = null,
        lanBypass: Boolean = true,
        mixedUser: String = "",
        mixedPassword: String = "",
        ipv6: Boolean = false,
        clashSecret: String = "",
        lanShare: Boolean = false,
        lanUser: String = "",
        lanPassword: String = "",
        adBlock: Boolean = false,
        presetProxyDomains: List<String> = PRESET_PROXY_DOMAINS,
        wgConfigText: String = "",
        legacyDevice: Boolean = false
    ): String {
        // 生成层防御：带语义不支持标记的节点不静默丢字段生成裸连配置
        // （完整校验在连接前 unsupportedReason，含 UUID 等格式）
        require(n.extraUnsupported.isBlank()) { n.extraUnsupported }
        groupOutbounds.values.forEach { gn ->
            require(gn.extraUnsupported.isBlank()) { gn.extraUnsupported }
        }
        fun isIp(v: String) = DnsValidate.isIpLiteral(v)
        // 多 DNS 全生效（v3.1审查#9）：sing-box 无 DNS fallback/group server 类型，
        // 按角色分配使每个地址都进活路径——第1个=直连(CN分流/直连final)，
        // 第2个=远程(经代理TCP)或引导解析，末个=引导解析；预设双DNS两条都真用。
        val plainList = dnsOpt.plainDns?.split(",")?.map { it.trim() }
            ?.filter { it.isNotEmpty() }?.distinct() ?: emptyList()
        val plainFirst = plainList.firstOrNull()
        val plainSecond = plainList.getOrNull(1)
        val bootstrapIp = plainList.lastOrNull() ?: "223.5.5.5"
        if (!dnsOpt.plainDns.isNullOrBlank())
            require(DnsValidate.validatePlainDnsList(dnsOpt.plainDns) == null) {
                DnsValidate.validatePlainDnsList(dnsOpt.plainDns) ?: "普通DNS无效" }
        require(DnsValidate.validateDoh(dnsOpt.doh) == null) {
            DnsValidate.validateDoh(dnsOpt.doh) ?: "DoH无效" }
        require(DnsValidate.validateDot(dnsOpt.dot) == null) {
            DnsValidate.validateDot(dnsOpt.dot) ?: "DoT无效" }
        // 直连模式 DNS 必须走 direct，不能 detour 到 proxy（否则直连模式仍经代理查 DNS）
        val dnsDetour: String? = if (mode == ProxyMode.DIRECT) null
            else proxyTag(n, wgConfigText.isNotBlank())
        val dnsServers = JSONArray()
        // 直连 DNS 也走 TCP：UDP 直连依赖 protect+绑接口，绑错/被运营商拦时
        // CN 域名全灭；主流公共 DNS 均支持 TCP 53
        dnsServers.put(JSONObject().put("type", "tcp").put("tag", "dns-direct")
            .put("server", plainFirst ?: "223.5.5.5"))
        // 引导解析单独建模、泄漏收敛（审查#9）：只有节点域名与 DoH/DoT 主机名走
        // dns-bootstrap，业务域名 final=dns-remote 经代理。国内 DoH IP（阿里）用
        // 加密 DoH 直连引导（IP字面量无需再解析、无明文UDP泄漏）；其余用末个
        // plain DNS 的 UDP（国外 DoH 直连易被阻断，不拿可用性换加密）。
        val bootstrapDohName = mapOf("223.5.5.5" to "dns.alidns.com",
            "223.6.6.6" to "dns.alidns.com")[bootstrapIp]
        dnsServers.put(if (bootstrapDohName != null)
            JSONObject().put("type", "https").put("tag", "dns-bootstrap")
                .put("server", bootstrapIp).put("path", "/dns-query")
                .put("tls", JSONObject().put("enabled", true)
                    .put("server_name", bootstrapDohName))
        else JSONObject().put("type", "udp").put("tag", "dns-bootstrap")
            .put("server", bootstrapIp))
        // 无 detour = 直连；detour 到空 direct 出站会让核心启动失败
        val remote = when {
            dnsOpt.doh.isNotBlank() -> {
                require(dnsOpt.doh.startsWith("https://") ||
                    dnsOpt.doh.startsWith("quic://")) { "DoH 必须以 https:// 或 quic:// 开头" }
                val dohBody = dnsOpt.doh.removePrefix("https://").removePrefix("quic://")
                val hp = ConfigParser.endpointHostPort(dohBody.substringBefore("/"))
                val dohHost = hp?.first
                    ?: dohBody.substringBefore("/").trim('[', ']')
                JSONObject().put("type", if (dnsOpt.doh.startsWith("quic://")) "quic" else "https")
                    .put("tag", "dns-remote").put("server", dohHost)
                    .apply {
                        if (hp != null && hp.second != 443) put("server_port", hp.second)
                        if (!isIp(dohHost)) put("tls", JSONObject().put("enabled", true)
                            .put("server_name", dohHost))
                    }
                    .put("path", "/" + dohBody.substringAfter("/", "dns-query")
                        .substringBefore("#").substringBefore("?"))
                    .apply { if (dnsDetour != null) put("detour", dnsDetour) }.put("domain_resolver", "dns-bootstrap")
            }
            dnsOpt.dot.isNotBlank() -> {
                val hp = ConfigParser.endpointHostPort(dnsOpt.dot.removePrefix("tls://"))
                val dotHost = hp?.first
                    ?: dnsOpt.dot.removePrefix("tls://").trim('[', ']')
                JSONObject().put("type", "tls").put("tag", "dns-remote")
                    .put("server", dotHost)
                    .apply {
                        if (hp != null && hp.second != 853) put("server_port", hp.second)
                        if (!isIp(dotHost)) put("tls", JSONObject().put("enabled", true)
                            .put("server_name", dotHost))
                    }
                    .apply { if (dnsDetour != null) put("detour", dnsDetour) }.put("domain_resolver", "dns-bootstrap")
            }
            // 远程 DNS 走 TCP：不依赖节点 UDP 中继（VLESS 等节点 UDP 不通时
            // UDP DNS 全灭表现为连上却上不了网，SOCKS TCP 探测却能通过）
            else -> JSONObject().put("type", "tcp").put("tag", "dns-remote")
                .put("server", plainSecond ?: plainFirst ?: "1.1.1.1")
                .apply { if (dnsDetour != null) put("detour", dnsDetour) }
        }
        dnsServers.put(remote)
        val validHosts = dnsOpt.hosts.filter { (k, v) -> DnsValidate.validateHostsEntry(k, v) == null }
        if (validHosts.isNotEmpty()) {
            val predefined = JSONObject()
            validHosts.forEach { (k, v) ->
                predefined.put(k.removePrefix("*."), JSONArray().put(v)) }
            dnsServers.put(JSONObject().put("type", "hosts").put("tag", "dns-hosts").put("predefined", predefined))
        }
        val dnsRules = JSONArray()
        if (validHosts.isNotEmpty()) {
            val exact = validHosts.keys.filter { !it.startsWith("*.") }
            val wild = validHosts.keys.filter { it.startsWith("*.") }
                .map { it.removePrefix("*.") }
            if (exact.isNotEmpty()) dnsRules.put(JSONObject()
                .put("domain", JSONArray(exact)).put("server", "dns-hosts"))
            if (wild.isNotEmpty()) dnsRules.put(JSONObject()
                .put("domain_suffix", JSONArray(wild)).put("server", "dns-hosts"))
        }
        if (mode == ProxyMode.RULE) {
            if (presetProxyDomains.isNotEmpty()) dnsRules.put(JSONObject()
                .put("domain_suffix", JSONArray(presetProxyDomains))
                .put("server", "dns-remote"))
            // 按自定义规则原顺序生成 DNS 决策，与数据路由首匹配一致：
            // PROXY/分组域名也生成 dns-remote 终止匹配，不被后面的
            // DIRECT/geosite-cn 抢先直连解析泄漏查询
            for (r in custom) {
                if (r.type == RuleType.IP_CIDR || r.type == RuleType.GEOIP_CN) continue
                val dr = JSONObject()
                when {
                    r.action == RuleAction.REJECT -> dr.put("action", "reject")
                    r.action == RuleAction.DIRECT -> dr.put("server", "dns-direct")
                    else -> dr.put("server", "dns-remote")
                }
                when (r.type) {
                    RuleType.DOMAIN_SUFFIX -> dr.put("domain_suffix",
                        JSONArray().put(r.value.removePrefix("*.")))
                    RuleType.DOMAIN_KEYWORD ->
                        dr.put("domain_keyword", JSONArray().put(r.value))
                    RuleType.GEOSITE_CN -> dr.put("rule_set",
                        JSONArray().put("geosite-cn"))
                    else -> {}
                }
                dnsRules.put(dr)
            }
            if (dnsOpt.split) dnsRules.put(JSONObject()
                .put("rule_set", JSONArray().put("geosite-cn")).put("server", "dns-direct"))
        }
        val wgEndpointEarly = if (wgConfigText.isNotBlank()) wgEndpoint(wgConfigText) else null
        if (adBlock && mode != ProxyMode.DIRECT) dnsRules.put(JSONObject()
            .put("domain_suffix", JSONArray(AD_DOMAINS)).put("action", "reject"))
        val routeRules = JSONArray()
        routeRules.put(JSONObject().put("action", "sniff"))
        routeRules.put(JSONObject().put("protocol", "dns").put("action", "hijack-dns"))
        // 兜底：写死解析器(8.8.8.8等)的53端口流量同样劫持进核心DNS，
        // 不靠 sniff 协议识别成败（识别漏了会落到 private/直连黑洞）
        routeRules.put(JSONObject().put("port", DNS_PORT).put("action", "hijack-dns"))
        // mixed 入口（探测/测速）强制走 proxy：不被自定义直连/国内规则骗成
        // 直连通而误判节点可用；直连模式无代理连接，入口走 direct
        if (mixedPassword.isNotEmpty()) routeRules.put(JSONObject()
            .put("inbound", JSONArray().put("mixed-in"))
            .put("outbound", if (mode == ProxyMode.DIRECT) "direct"
                else proxyTag(n, wgEndpointEarly != null)))
        // IPv6 黑洞防护（v3.3真机）：未开 IPv6 时 v6 在自定义/私网规则之前
        // 快速拒绝，自定义 v6 直连规则也不能绕过开关长挂起；TUN 仍双栈
        // 抓 v6 防泄漏，DNS ipv4_only 不下发 AAAA，App 立即走 IPv4
        if (!ipv6) routeRules.put(JSONObject()
            .put("ip_version", IP_VERSION_6).put("action", "reject"))
        if (adBlock && mode != ProxyMode.DIRECT) {
            routeRules.put(JSONObject().put("domain_suffix", JSONArray(AD_DOMAINS))
                .put("action", "reject"))
            routeRules.put(JSONObject().put("domain_keyword",
                JSONArray().put("doubleclick").put("googlesyndication")
                    .put("adservice").put("adsystem")).put("action", "reject"))
        }
        for (r in if (mode == ProxyMode.RULE) custom else emptyList()) {
            val rule = JSONObject()
            // 动作权威（审查P2#10）：DIRECT/REJECT 时残留 group 不得覆盖动作
            when {
                r.action == RuleAction.REJECT -> rule.put("action", "reject")
                r.action == RuleAction.DIRECT -> rule.put("outbound", "direct")
                r.group.isNotBlank() && groupOutbounds.containsKey(r.group) ->
                    rule.put("outbound", "group:" + r.group)
                else -> rule.put("outbound", proxyTag(n, wgEndpointEarly != null))
            }
            when (r.type) {
                RuleType.DOMAIN_SUFFIX -> rule.put("domain_suffix", JSONArray().put(r.value.removePrefix("*.")))
                RuleType.DOMAIN_KEYWORD -> rule.put("domain_keyword", JSONArray().put(r.value))
                RuleType.IP_CIDR -> rule.put("ip_cidr", JSONArray().put(if (r.value.contains("/")) r.value else r.value + if (r.value.contains(":")) "/128" else "/32"))
                RuleType.GEOIP_CN -> rule.put("rule_set", JSONArray().put("geoip-cn"))
                RuleType.GEOSITE_CN -> rule.put("rule_set", JSONArray().put("geosite-cn"))
            }
            routeRules.put(rule)
        }
        if (mode == ProxyMode.RULE && presetProxyDomains.isNotEmpty()) routeRules.put(JSONObject()
            .put("domain_suffix", JSONArray(presetProxyDomains))
            .put("outbound", proxyTag(n, wgEndpointEarly != null)))
        if (lanBypass) routeRules.put(JSONObject().put("ip_is_private", true).put("outbound", "direct"))
        if (mode == ProxyMode.RULE) {
            routeRules.put(JSONObject().put("rule_set", JSONArray().put("geosite-cn")).put("outbound", "direct"))
            routeRules.put(JSONObject().put("rule_set", JSONArray().put("geoip-cn")).put("outbound", "direct"))
        }
        fun ruleSet(tag: String, url: String): JSONObject =
            if (ruleSetDir != null) JSONObject().put("type", "local").put("tag", tag)
                .put("format", "binary").put("path", "$ruleSetDir/$tag.srs")
            else JSONObject().put("type", "remote").put("tag", tag).put("format", "binary")
                .put("url", url).put("download_detour", "proxy")
        val wgEndpoint = wgEndpointEarly
        val outbounds = JSONArray()
        if (wgEndpoint == null) {
            outbounds.put(outbound(n, "proxy"))
            // ShadowTLS 内层 SS：detour 到 shadowtls 出站
            if (n.protocol == "shadowtls" && n.method.isNotEmpty())
                outbounds.put(JSONObject().put("type", "shadowsocks").put("tag", "proxy-ss")
                    .put("server", n.server).put("server_port", n.port)
                    .put("method", n.method).put("password", n.detourPassword)
                    .put("detour", "proxy"))
        }
        groupOutbounds.forEach { (gname, gn) -> outbounds.put(outbound(gn, "group:$gname")) }
        outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))
        val root = JSONObject()
            .put("log", JSONObject().put("level", "warn").put("timestamp", true))
            .put("dns", JSONObject().put("servers", dnsServers).put("rules", dnsRules)
                .put("final", if (mode == ProxyMode.DIRECT && dnsOpt.doh.isBlank() && dnsOpt.dot.isBlank())
                    "dns-direct" else "dns-remote")
                .put("strategy", if (ipv6) "prefer_ipv4" else "ipv4_only")
                .put("reverse_mapping", true))
            .put("inbounds", JSONArray()
                .put(JSONObject().put("type", "tun").put("tag", "tun-in")
                    .put("address", JSONArray().put("172.19.0.1/30").put("fdfe:dcba:9876::1/126"))
                    .put("mtu", if (legacyDevice) LEGACY_TUN_MTU else TUN_MTU)
                    // strict_route 必须开，DNS 劫持在 Android 上靠它才生效；
                    // dns_mode 显式 hijack。stack 用 gvisor（兼容性最好，
                    // mixed 的 system TCP 栈在部分 ROM 上 NAT 回程异常）；
                    // mtu 1500（9000 巨帧在部分机型/节点路径上黑洞）；老机兼容模式
                    // （32位/API<29，如荣耀5X）：mtu1400、strict_route关、
                    // endpoint_independent_nat关，对齐 mihomo/悦通默认 TUN 行为，
                    // 旧内核/旧ROM上 strict_route 路由排除易黑洞或建TUN失败
                    .put("dns_mode", "hijack")
                    .put("auto_route", true).put("strict_route", !legacyDevice)
                    .put("stack", "gvisor")
                    .put("endpoint_independent_nat", !legacyDevice))
                // 本地 SOCKS 入口：App 本身被排除在 TUN 外，出站探测/下载测速
                // 必须经它才真正走代理，否则测的是直连（假测速）。每会话随机
                // 凭据认证（审查#1）：同机其他 App 不能借它绕分应用排除走代理。
                // 无凭据不生成 mixed 入口（绝不匿名开放本机代理入口）
                .apply {
                    if (lanShare && lanPassword.isNotEmpty()) put(JSONObject()
                        .put("type", "mixed").put("tag", "lan-in")
                        .put("listen", "0.0.0.0").put("listen_port", LAN_PORT)
                        .put("users", JSONArray().put(JSONObject()
                            .put("username", lanUser.ifEmpty { "nexa" })
                            .put("password", lanPassword))))
                    if (mixedPassword.isNotEmpty()) put(JSONObject()
                        .put("type", "mixed").put("tag", "mixed-in")
                        .put("listen", "127.0.0.1").put("listen_port", MIXED_PORT)
                        .put("users", JSONArray().put(JSONObject()
                            .put("username", mixedUser.ifEmpty { "qingfeng" })
                            .put("password", mixedPassword))))
                })
            .apply { if (clashSecret.isNotEmpty()) put("experimental", JSONObject()
                .put("clash_api", JSONObject()
                    .put("external_controller", "127.0.0.1:$CLASH_PORT")
                    .put("secret", clashSecret))) }
            .apply { if (wgEndpoint != null) put("endpoints", JSONArray().put(wgEndpoint)) }
            .put("outbounds", outbounds)
            .put("route", JSONObject().put("rules", routeRules)
                .put("final", when {
                    mode == ProxyMode.DIRECT -> "direct"
                    wgEndpoint == null && n.protocol == "shadowtls" &&
                        n.method.isNotEmpty() -> "proxy-ss"
                    else -> "proxy" })
                .put("auto_detect_interface", true)
                .put("default_domain_resolver", "dns-bootstrap")
                .apply { if (mode == ProxyMode.RULE) put("rule_set", JSONArray()
                    .put(ruleSet("geosite-cn", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"))
                    .put(ruleSet("geoip-cn", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"))) })
        return root.toString()
    }

    private fun tls(raw: ProxyNode, defaultAlpn: String = ""): JSONObject {
        val n = raw.normalized()
        val t = JSONObject().put("enabled", true)
            .put("server_name", n.sni.ifEmpty { n.server })
            .put("insecure", n.insecure)
        if (n.disableSni) t.put("disable_sni", true)
        val alpn = n.alpn.ifEmpty { defaultAlpn }
        if (alpn.isNotEmpty()) t.put("alpn", JSONArray(alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }))
        // fp=none/unsafe/空 表示不用 uTLS，不能把 none/unsafe 当指纹名传给核心
        if (n.fingerprint.isNotEmpty() && n.fingerprint !in listOf("none", "unsafe"))
            t.put("utls", JSONObject().put("enabled", true).put("fingerprint", n.fingerprint))
        DnsValidate.normalizePinSha256(n.pinSha256)?.let { pin ->
            t.put("certificate_public_key_sha256", JSONArray().put(pin))
        }
        if (n.security == "reality") t.put("reality", JSONObject()
            .put("enabled", true).put("public_key", n.publicKey).put("short_id", n.shortId))
        return t
    }

    @Suppress("CyclomaticComplexMethod", "NestedBlockDepth")
    private fun transport(raw: ProxyNode): JSONObject? { val n = raw.normalized(); return when (n.network) {
        "ws" -> JSONObject().put("type", "ws").put("path", n.path.ifEmpty { "/" })
            .apply {
                if (n.host.isNotEmpty()) put("headers", JSONObject().put("Host", n.host))
                if (n.wsEarlyData > 0) {
                    put("max_early_data", n.wsEarlyData)
                    put("early_data_header_name",
                        n.wsEarlyDataHeader.ifEmpty { "Sec-WebSocket-Protocol" })
                }
            }
        // 核心 lx 带 with_xhttp（v3.4 核实 build tags），生成 xhttp 传输
        "xhttp" -> JSONObject().put("type", "xhttp")
            .put("path", n.path.ifEmpty { "/" })
            .apply {
                if (n.host.isNotEmpty()) put("host", n.host)
                if (n.xhttpMode.isNotEmpty()) put("mode", n.xhttpMode)
                if (n.xhttpExtra.isNotEmpty()) {
                    val eo = JSONObject(n.xhttpExtra); val ek = eo.keys()
                    while (ek.hasNext()) { val k = ek.next(); put(k, eo.get(k)) }
                }
            }
        "grpc" -> JSONObject().put("type", "grpc").put("service_name", n.path)
        "http", "h2" -> JSONObject().put("type", "http")
            .apply {
                if (n.host.isNotEmpty()) put("host", JSONArray(n.host.split(",").map { it.trim() }))
                put("path", n.path.ifEmpty { "/" })
            }
        "httpupgrade" -> JSONObject().put("type", "httpupgrade").put("path", n.path.ifEmpty { "/" })
            .apply { if (n.host.isNotEmpty()) put("host", n.host) }
        "quic" -> JSONObject().put("type", "quic")
        else -> null // tcp 无传输层
    } }

    @Suppress("LongMethod", "CyclomaticComplexMethod")
    private fun outbound(raw: ProxyNode, tag: String): JSONObject {
        val n = raw.normalized()
        val o = JSONObject().put("type", n.protocol).put("tag", tag)
            .put("server", n.server).put("server_port", n.port)
            .put("domain_resolver", "dns-bootstrap")
        if (n.domainStrategy.isNotEmpty())
            o.put("domain_strategy", n.domainStrategy)
        when (n.protocol) {
            "vless" -> {
                o.put("uuid", n.uuid)
                if (n.flow.isNotEmpty()) o.put("flow", n.flow)
                if (n.packetEncoding.isNotEmpty() && n.packetEncoding != "none")
                    o.put("packet_encoding", n.packetEncoding)
                if (n.security == "tls" || n.security == "reality") o.put("tls", tls(n))
                transport(n)?.let { o.put("transport", it) }
            }
            "vmess" -> {
                o.put("uuid", n.uuid).put("alter_id", n.alterId)
                    .put("security", n.method.ifEmpty { "auto" })
                if (n.security == "tls" || n.security == "reality") o.put("tls", tls(n))
                transport(n)?.let { o.put("transport", it) }
            }
            "trojan" -> {
                o.put("password", n.password).put("tls", tls(n))
                transport(n)?.let { o.put("transport", it) }
            }
            "shadowsocks" -> o.put("method", n.method).put("password", n.password)
            "socks", "http" -> {
                if (n.uuid.isNotEmpty()) o.put("username", n.uuid)
                if (n.password.isNotEmpty()) o.put("password", n.password)
                if (n.protocol == "socks") o.put("version", "5")
                if (n.protocol == "http" && n.security == "tls") o.put("tls", tls(n))
            }
            "hysteria2" -> {
                o.put("password", n.password)
                if (n.upMbps > 0) o.put("up_mbps", n.upMbps)
                if (n.downMbps > 0) o.put("down_mbps", n.downMbps)
                if (n.serverPorts.isNotBlank()) o.put("server_ports",
                    JSONArray(n.serverPorts.split(",").map { val p = it.trim().replace("-", ":"); if (p.contains(":")) p else "$p:$p" }))
                if (n.hopIntervalSec > 0)
                    o.put("hop_interval", "${n.hopIntervalSec}s")
                if (n.obfs.isNotEmpty()) o.put("obfs", JSONObject()
                    .put("type", n.obfs).put("password", n.obfsPassword))
                o.put("tls", tls(n, "h3"))
            }
            "tuic" -> {
                o.put("uuid", n.uuid).put("password", n.password)
                    .put("congestion_control", n.congestion.ifEmpty { "bbr" })
                    .put("udp_relay_mode", n.udpRelayMode.ifEmpty { "native" })
                    .put("zero_rtt_handshake", n.zeroRtt)
                    .put("tls", tls(n, "h3"))
            }
            "anytls" -> o.put("password", n.password).put("tls", tls(n))
            "shadowtls" -> {
                // sing-box: shadowtls 出站做伪装层，内层 SS 经 detour 走它
                o.put("version", n.shadowVersion).put("password", n.password)
                    .put("tls", tls(n))
            }
        }
        return o
    }
}
