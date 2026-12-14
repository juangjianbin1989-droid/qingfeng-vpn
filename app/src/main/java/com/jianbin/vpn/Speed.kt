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
    /** 延迟新鲜度：10 分钟内测的才算数，过期延迟不参与优选（latencyAt=0 为旧数据，
     *  视为过期需重测；HY2/TUIC 等 UDP 节点 TCP 测不到时靠连接成功回填） */
    const val LATENCY_FRESH_MS = 600_000L
    fun freshLatency(n: NodeConfig, now: Long = System.currentTimeMillis()): Long =
        // latencyAt=0 为旧版本数据（无时间戳）宽限视为新鲜，测过一次后有戳
        if (n.latencyMs >= 0 && (n.latencyAt == 0L ||
                now - n.latencyAt in 0..LATENCY_FRESH_MS))
            n.latencyMs else -1
    fun sortByLatency(nodes: List<NodeConfig>): List<NodeConfig> =
        nodes.sortedWith(compareBy(
            { val f = freshLatency(it); if (f < 0) Long.MAX_VALUE else f },
            { it.name }))
    fun fastest(nodes: List<NodeConfig>): NodeConfig? =
        nodes.filter { freshLatency(it) >= 0 }.minByOrNull { freshLatency(it) }
    fun latencyLabel(ms: Long): String = if (ms < 0) "超时" else "${ms}ms"
}

/**
 * SOCKS5 客户端（带用户名/密码认证，RFC1928/1929）。
 * mixed 入口每会话随机凭据后，探测/测速必须带认证；不用全局 Authenticator
 * （作用域过大且安卓实现不一），手工握手保证认证真发出、凭据只给本机入口。
 */
// 协议字节常量与参数个数为 SOCKS5/HTTP 握手固有形态，非可读性问题
@Suppress("MagicNumber", "LongParameterList", "CyclomaticComplexMethod",
    "ThrowsCount", "TooGenericExceptionCaught")
object Socks5 {
    fun connect(proxyHost: String, proxyPort: Int, user: String, password: String,
                destHost: String, destPort: Int, timeoutMs: Int = 6000): java.net.Socket {
        val socket = java.net.Socket()
        try {
            socket.connect(java.net.InetSocketAddress(proxyHost, proxyPort), timeoutMs)
            socket.soTimeout = timeoutMs
            handshake(socket.getInputStream(), socket.getOutputStream(),
                user, password, destHost, destPort)
            return socket
        } catch (t: Throwable) {
            runCatching { socket.close() }
            throw t
        }
    }

    /** SOCKS5 握手（流接口便于单测验协议字节，不依赖真 socket） */
    fun handshake(ins: java.io.InputStream, out: java.io.OutputStream,
                  user: String, password: String, destHost: String, destPort: Int) {
            fun readFully(n: Int): ByteArray {
                val buf = ByteArray(n); var off = 0
                while (off < n) {
                    val r = ins.read(buf, off, n - off)
                    if (r < 0) throw java.io.IOException("SOCKS 握手被对端关闭")
                    off += r
                }
                return buf
            }
            val useAuth = password.isNotEmpty()
            out.write(if (useAuth) byteArrayOf(0x05, 0x01, 0x02)
                      else byteArrayOf(0x05, 0x01, 0x00)); out.flush()
            val greet = readFully(2)
            if (greet[0] != 0x05.toByte()) throw java.io.IOException("SOCKS 版本异常")
            when (greet[1].toInt() and 0xFF) {
                0x00 -> if (useAuth) throw java.io.IOException("SOCKS 入口未要求认证（配置未生效）")
                0x02 -> {
                    if (!useAuth) throw java.io.IOException("SOCKS 入口要求认证但无凭据")
                    val u = user.toByteArray(Charsets.UTF_8)
                    val pw = password.toByteArray(Charsets.UTF_8)
                    require(u.size in 1..255 && pw.size in 1..255) { "SOCKS 凭据长度无效" }
                    out.write(byteArrayOf(0x01, u.size.toByte()) + u +
                        byteArrayOf(pw.size.toByte()) + pw); out.flush()
                    val auth = readFully(2)
                    if (auth[1] != 0x00.toByte()) throw java.io.IOException("SOCKS 认证失败")
                }
                else -> throw java.io.IOException("SOCKS 认证方式不支持：${greet[1]}")
            }
            val hostBytes = destHost.toByteArray(Charsets.UTF_8)
            require(hostBytes.size in 1..255) { "目标主机名过长" }
            out.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()) +
                hostBytes + byteArrayOf((destPort shr 8).toByte(), destPort.toByte()))
            out.flush()
            val head = readFully(4)
            if (head[0] != 0x05.toByte() || head[1] != 0x00.toByte())
                throw java.io.IOException("SOCKS 连接失败 rep=${head[1].toInt() and 0xFF}")
            when (head[3].toInt() and 0xFF) {
                0x01 -> readFully(4)
                0x03 -> readFully(readFully(1)[0].toInt() and 0xFF)
                0x04 -> readFully(16)
                else -> throw java.io.IOException("SOCKS 绑定地址类型异常")
            }
            readFully(2) // bound port
    }

    /** 经 SOCKS 发 HTTP GET 并读响应头；返回 (状态码, 头后剩余流, 响应头map小写key)。
     *  调用方负责关闭 socket。https 时先 TLS 包装。 */
    fun httpGet(socket: java.net.Socket, host: String, port: Int, path: String,
                https: Boolean, timeoutMs: Int): Triple<Int, java.io.InputStream, Map<String, String>> {
        val stream: java.net.Socket = if (https) {
            val factory = javax.net.ssl.SSLSocketFactory.getDefault()
                as javax.net.ssl.SSLSocketFactory
            val ssl = factory.createSocket(socket, host, port, true)
                as javax.net.ssl.SSLSocket
            ssl.soTimeout = timeoutMs
            ssl.sslParameters = ssl.sslParameters.apply {
                endpointIdentificationAlgorithm = "HTTPS" }
            ssl.startHandshake()
            ssl
        } else socket
        stream.soTimeout = timeoutMs
        val out = stream.getOutputStream()
        out.write(("GET $path HTTP/1.1\r\nHost: $host\r\n" +
            "User-Agent: " + AppVersion.UA + "\r\nConnection: close\r\n\r\n")
            .toByteArray(Charsets.UTF_8)); out.flush()
        val ins = java.io.BufferedInputStream(stream.getInputStream())
        fun readLine(): String {
            val sb = StringBuilder()
            while (true) {
                val b = ins.read()
                if (b < 0 || b == '\n'.code) break
                if (b != '\r'.code) sb.append(b.toChar())
                if (sb.length > 8192) throw java.io.IOException("HTTP 响应头过长")
            }
            return sb.toString()
        }
        val status = readLine().split(" ").getOrNull(1)?.toIntOrNull()
            ?: throw java.io.IOException("HTTP 响应状态行异常")
        val headers = mutableMapOf<String, String>()
        while (true) {
            val line = readLine()
            if (line.isEmpty()) break
            val i = line.indexOf(':')
            if (i > 0) headers[line.substring(0, i).trim().lowercase()] =
                line.substring(i + 1).trim()
        }
        return Triple(status, ins, headers)
    }
}
