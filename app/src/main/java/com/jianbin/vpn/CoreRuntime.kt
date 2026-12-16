package com.jianbin.vpn

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 跨进程日志与核心状态。
 * 核心跑在 :singbox 进程，SharedPreferences 是进程内缓存、跨进程读不到新值
 * （旧版主界面永远读到 xrayRunning=false，误报“核心未启动”），
 * 因此状态与日志一律走 filesDir 文件，主进程轮询文件。
 */
/** 版本号单点：UA/设置页/构建脚本/gradle 都以此为准（CI 校验一致） */
object AppVersion {
    const val NAME = "3.8"
    const val CODE = 38
    const val UA = "QingFengVPN/3.8"
}

/** 日志脱敏：公网 IP 与域名不进日志文件（导出日志不泄节点地址） */
@Suppress("MagicNumber")
object LogRedact {
    private val ipv4 = Regex("\\b(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\b")
    private val domain = Regex(
        "\\b[a-zA-Z0-9-]+(\\.[a-zA-Z0-9-]+)*\\." +
            "(com|net|org|cn|io|me|top|xyz|info|biz|cc|tv|dev|app|online|site)\\b")
    fun redact(msg: String): String {
        var out = ipv4.replace(msg) { m ->
            val a = m.groupValues[1].toIntOrNull() ?: 0
            val b = m.groupValues[2].toIntOrNull() ?: 0
            val priv = a == 10 || a == 127 || (a == 172 && b in 16..31) ||
                (a == 192 && b == 168) || a == 0
            if (priv) m.value else "*.*.*.*"
        }
        out = domain.replace(out, "***.***")
        return out
    }
}

/** subscription-userinfo 头解析：upload/download/total/expire 展示 */
@Suppress("MagicNumber", "ReturnCount")
object SubUserinfo {
    data class Info(val upload: Long, val download: Long,
                    val total: Long, val expireSec: Long) {
        fun remainingRatio(): Double =
            if (total > 0) maxOf(0.0, (total - upload - download).toDouble() / total) else -1.0
        fun isLow(): Boolean = remainingRatio() in 0.0..0.1
        fun label(nowSec: Long = System.currentTimeMillis() / 1000): String {
            fun fmt(b: Long): String = when {
                b < 1024 -> "$b B"
                b < 1048576 -> "%.1f KB".format(b / 1024.0)
                b < 1073741824 -> "%.1f MB".format(b / 1048576.0)
                else -> "%.2f GB".format(b / 1073741824.0)
            }
            val used = upload + download
            val traffic = if (total > 0)
                "已用 ${fmt(used)} / 总量 ${fmt(total)} / 剩余 ${fmt(maxOf(0, total - used))}"
                else "已用 ${fmt(used)} / 总量未知"
            val expiry = when {
                expireSec <= 0 -> ""
                expireSec < nowSec -> " · 已到期"
                else -> " · " + ((expireSec - nowSec) / 86400) + "天后到期"
            }
            return traffic + expiry
        }
    }
    fun parse(raw: String?): Info? {
        if (raw.isNullOrBlank()) return null
        val map = raw.split(";").mapNotNull {
            val kv = it.split("=", limit = 2)
            if (kv.size == 2) kv[0].trim().lowercase() to
                (kv[1].trim().toLongOrNull() ?: return@mapNotNull null)
            else null
        }.toMap()
        if (map.isEmpty()) return null
        return Info(map["upload"] ?: 0, map["download"] ?: 0,
            map["total"] ?: 0, map["expire"] ?: 0)
    }
}

private const val MAX_LOG_LINE = 2000
private const val LOG_TAIL_BYTES = 256L * 1024L

object CoreLog {
    @Volatile private var logFile: File? = null
    // 异步落盘（审查#14）：核心 writeDebugMessage 在 Go 回调线程高频调用，
    // 同步文件锁+IO 会堵核心；单线程队列串行写，满则丢弃并计数，不阻塞调用方。
    private val queue = java.util.concurrent.LinkedBlockingQueue<() -> Unit>(512)
    @Volatile private var workerStarted = false
    private val dropped = java.util.concurrent.atomic.AtomicInteger(0)

    fun init(context: Context) {
        if (logFile == null) logFile = File(context.filesDir, "core.log")
        if (!workerStarted) synchronized(this) {
            if (!workerStarted) {
                workerStarted = true
                Thread {
                    while (true) runCatching { queue.take().invoke() }
                }.apply { isDaemon = true; name = "core-log" }.start()
            }
        }
    }

    private fun enqueue(task: () -> Unit) {
        if (!queue.offer(task)) dropped.incrementAndGet()
    }

    fun add(msg: String) {
        val f = logFile ?: return
        // 脱敏 + 单条截断：核心 warn 日志可能带域名/IP/超长行
        val safe = LogRedact.redact(msg).take(MAX_LOG_LINE)
        enqueue { writeLine(f, safe) }
    }

    @Suppress("MagicNumber")
    @Synchronized
    private fun writeLine(f: File, msg: String) {
        runCatching {
            // 跨进程文件锁：主进程与 :singbox 同时写/轮转不互相截断
            java.io.RandomAccessFile(f, "rw").use { raf ->
                val lock = runCatching { raf.channel.lock() }.getOrNull()
                try {
                    if (raf.length() > 512 * 1024) {
                        // 有界尾部读取轮转，不全量 readLines 进内存（审查P3#20）
                        val tailBytes = 256 * 1024L
                        val keep = minOf(raf.length(), tailBytes)
                        val buf = ByteArray(keep.toInt())
                        raf.seek(raf.length() - keep); raf.readFully(buf)
                        val tail = String(buf, Charsets.UTF_8).lines()
                            .filter { it.isNotBlank() }.takeLast(400)
                        raf.setLength(0); raf.seek(0)
                        raf.write((tail.joinToString("\n") + "\n").toByteArray())
                    }
                    val t = SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault()).format(Date())
                    raf.seek(raf.length())
                    val dropCount = dropped.getAndSet(0)
                    val dropNote = if (dropCount > 0)
                        "（日志队列满丢弃${dropCount}条）" else ""
                    raf.write("$t  $msg$dropNote\n".toByteArray())
                } finally { runCatching { lock?.release() } }
            }
        }
    }

    /** 等队列排空（读日志前调用，保证刚写的能读到）；超时不等 */
    fun flush(timeoutMs: Long = 800) {
        if (!workerStarted) return
        val latch = java.util.concurrent.CountDownLatch(1)
        if (queue.offer { latch.countDown() })
            runCatching { latch.await(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS) }
    }

    /** 最新在前（有界尾读 256KB，不全量进内存） */
    @Synchronized
    fun read(context: Context): List<String> {
        init(context); flush()
        val f = logFile ?: return emptyList()
        return runCatching {
            if (!f.exists()) return@runCatching emptyList()
            // 与写/轮转同一把跨进程锁，避免读到轮转中间态（审查P3#20）
            java.io.RandomAccessFile(f, "r").use { raf ->
                val lock = runCatching { raf.channel.lock(0L, Long.MAX_VALUE, true) }.getOrNull()
                try {
                    val keep = minOf(raf.length(), LOG_TAIL_BYTES)
                    raf.seek(raf.length() - keep)
                    val buf = ByteArray(keep.toInt())
                    raf.readFully(buf)
                    String(buf, Charsets.UTF_8).lines()
                        .filter { it.isNotBlank() }.asReversed()
                } finally { runCatching { lock?.release() } }
            }
        }.getOrDefault(emptyList())
    }

    fun clear(context: Context) {
        init(context)
        val f = logFile ?: return
        enqueue {
            runCatching {
                java.io.RandomAccessFile(f, "rw").use { raf ->
                    val lock = runCatching { raf.channel.lock() }.getOrNull()
                    try { raf.setLength(0) } finally { runCatching { lock?.release() } }
                }
            }
        }
        flush()
    }
}

/**
 * 外部操控校验（审查#4）：MainActivity 是 exported 启动入口，其他 App 可发
 * 显式 Intent 带 toggle/disconnect extra 操控连接。控制动作必须同时满足
 * action 匹配 + 本机随机令牌（存私有 prefs，只有本 App 的 PendingIntent/
 * 内部启动带得上），extra 单独出现一律忽略。
 */
object ControlAuth {
    const val ACTION_TOGGLE = "com.jianbin.vpn.TOGGLE"
    const val ACTION_DISCONNECT = "com.jianbin.vpn.DISCONNECT"
    const val ACTION_CONNECT = "com.jianbin.vpn.CONNECT"
    const val ACTION_OPEN = "com.jianbin.vpn.OPEN"
    const val EXTRA_TOKEN = "controlToken"
    private val processLock = java.util.concurrent.locks.ReentrantLock()

    /**
     * 令牌存私有文件 + 跨进程文件锁（主进程/磁贴/:singbox 并发首创不竞态
     * 生成两个令牌互相失效）；旧 prefs 令牌迁移保留，已发出的
     * PendingIntent 不失效。
     */
    @Suppress("NestedBlockDepth")
    fun token(context: Context): String {
        processLock.lock()
        try {
            val file = File(context.filesDir, "control-token.txt")
            val lockFile = File(context.filesDir, "control-token.lock")
            java.io.RandomAccessFile(lockFile, "rw").use { raf ->
                val lock = runCatching { raf.channel.lock() }.getOrNull()
                try {
                    val existing = runCatching {
                        if (file.exists()) file.readText().trim() else ""
                    }.getOrDefault("")
                    if (existing.isNotEmpty()) return existing
                    val prefs = context.getSharedPreferences(
                        "vpn", Context.MODE_PRIVATE)
                    val migrated = prefs.getString("controlToken", null)
                    val t = if (!migrated.isNullOrEmpty()) migrated
                        else java.util.UUID.randomUUID().toString() +
                            java.util.UUID.randomUUID().toString()
                    val tmp = File(context.filesDir,
                        "control-token.${android.os.Process.myPid()}.tmp")
                    tmp.writeText(t)
                    runCatching { tmp.setReadable(false, false) }
                    runCatching { tmp.setReadable(true, true) }
                    if (!tmp.renameTo(file)) { file.writeText(t); tmp.delete() }
                    return t
                } finally { runCatching { lock?.release() } }
            }
        } finally { processLock.unlock() }
    }

    fun validToken(expected: String?, provided: String?): Boolean {
        if (expected.isNullOrEmpty() || provided.isNullOrEmpty()) return false
        return java.security.MessageDigest.isEqual(
            expected.toByteArray(Charsets.UTF_8), provided.toByteArray(Charsets.UTF_8))
    }

    fun isAuthorized(context: Context, intent: android.content.Intent?): Boolean =
        intent != null && validToken(token(context), intent.getStringExtra(EXTRA_TOKEN))
}

object CoreState {
    data class State(
        val running: Boolean, val error: String?, val ts: Long,
        val step: String? = null, val session: String? = null
    ) {
        /** running=true 只是快照：核心进程崩溃/被杀时文件会残留 true，
         *  必须结合心跳新鲜度判断存活（服务运行期每 10 秒刷新 ts） */
        fun isAlive(now: Long = System.currentTimeMillis()): Boolean =
            running && now - ts in 0..35_000
        /** starting/stopping 不是已停止：waitStopped 不能把它们算停 */
        val isStarting: Boolean get() = !running && error == null &&
            step != null && step != "已停止"
        val isStopped: Boolean get() = !running && !isStarting
    }

    private fun file(context: Context) = File(context.filesDir, "core-state.txt")

    /** 跨进程文件锁（审查P2#15）：@Synchronized 只锁进程内，主进程与 :singbox
     *  并发写靠 rename last-writer-wins 会互相覆盖；锁内完成写+rename 串行化 */
    // 进程内锁先行：同 JVM 多 channel 文件锁会抛 OverlappingFileLockException，
    // 旧实现吞掉后无锁执行使跨进程互斥失效；文件锁失败中止不兜底执行
    private val processLock = java.util.concurrent.locks.ReentrantLock()
    private fun <T> withFileLock(context: Context, block: () -> T): T {
        processLock.lock()
        try {
            val lockFile = File(context.filesDir, "core-state.lock")
            java.io.RandomAccessFile(lockFile, "rw").use { raf ->
                val lock = raf.channel.lock()
                try { return block() }
                finally { runCatching { lock.release() } }
            }
        } finally { processLock.unlock() }
    }

    /** 条件写：当前 session 与 expected 不符（已有更新会话）时不覆盖 */
    fun writeIfSession(
        context: Context, expectedSession: String, running: Boolean,
        error: String? = null, step: String? = null
    ): Boolean = runCatching { withFileLock(context) {
        val cur = readLocked(context)
        if (cur?.session != null && cur.session != expectedSession) false
        else { writeLocked(context, running, error, step, expectedSession); true }
    } }.getOrDefault(false)

    private fun readLocked(context: Context): State? {
        val f = file(context)
        if (!f.exists()) return null
        val map = f.readLines().mapNotNull {
            val i = it.indexOf('=')
            if (i > 0) it.substring(0, i) to it.substring(i + 1) else null
        }.toMap()
        return State(
            running = map["running"] == "true",
            error = map["error"]?.takeIf { it.isNotBlank() },
            ts = map["ts"]?.toLongOrNull() ?: 0L,
            step = map["step"]?.takeIf { it.isNotBlank() },
            session = map["session"]?.takeIf { it.isNotBlank() }
        )
    }
    private fun writeLocked(
        context: Context, running: Boolean, error: String?,
        step: String?, session: String?
    ) {
        val tmp = File(context.filesDir,
            "core-state.${android.os.Process.myPid()}.${Thread.currentThread().id}.tmp")
        val ctrl = Regex("[\r\n\u0000-\u001F]")
        tmp.writeText(
            "ts=${System.currentTimeMillis()}\nrunning=$running\n" +
                "error=${(error ?: "").replace(ctrl, " ")}\n" +
                "step=${(step ?: "").replace(ctrl, " ")}\n" +
                "session=${(session ?: "").replace(ctrl, " ")}\n" +
                "pid=${android.os.Process.myPid()}\n"
        )
        if (!tmp.renameTo(file(context))) {
            file(context).writeText(tmp.readText()); tmp.delete()
        }
    }

    fun write(
        context: Context, running: Boolean, error: String? = null,
        step: String? = null, session: String? = null
    ) {
        runCatching { withFileLock(context) {
            writeLocked(context, running, error, step, session)
        } }
    }

    fun read(context: Context): State? =
        runCatching { withFileLock(context) { readLocked(context) } }.getOrNull()
}
