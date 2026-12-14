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
object CoreLog {
    @Volatile private var logFile: File? = null
    // 异步落盘（审查#14）：核心 writeDebugMessage 在 Go 回调线程高频调用，
    // 同步文件锁+IO 会堵核心；单线程队列串行写，满则丢弃并计数，不阻塞调用方。
    private val queue = java.util.concurrent.LinkedBlockingQueue<() -> Unit>(512)
    @Volatile private var workerStarted = false
    @Volatile private var dropped = 0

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
        if (!queue.offer(task)) dropped++
    }

    fun add(msg: String) {
        val f = logFile ?: return
        enqueue { writeLine(f, msg) }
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
                    val dropNote = if (dropped > 0) "（日志队列满丢弃${dropped}条）" else ""
                    if (dropped > 0) dropped = 0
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

    /** 最新在前 */
    fun read(context: Context): List<String> {
        init(context); flush()
        val f = logFile ?: return emptyList()
        return runCatching {
            if (!f.exists()) return@runCatching emptyList()
            // 与写/轮转同一把跨进程锁，避免读到轮转中间态（审查P3#20）
            java.io.RandomAccessFile(f, "r").use { raf ->
                val lock = runCatching { raf.channel.lock(0L, Long.MAX_VALUE, true) }.getOrNull()
                try {
                    val buf = ByteArray(raf.length().toInt())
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
    const val EXTRA_TOKEN = "ctl"

    @Synchronized
    fun token(context: Context): String {
        val prefs = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)
        var t = prefs.getString("controlToken", null)
        if (t.isNullOrEmpty()) {
            t = java.util.UUID.randomUUID().toString() +
                java.util.UUID.randomUUID().toString()
            prefs.edit().putString("controlToken", t).commit()
        }
        return t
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
    }

    private fun file(context: Context) = File(context.filesDir, "core-state.txt")

    /** 跨进程文件锁（审查P2#15）：@Synchronized 只锁进程内，主进程与 :singbox
     *  并发写靠 rename last-writer-wins 会互相覆盖；锁内完成写+rename 串行化 */
    private fun <T> withFileLock(context: Context, block: () -> T): T {
        val lockFile = File(context.filesDir, "core-state.lock")
        var raf: java.io.RandomAccessFile? = null
        var lock: java.nio.channels.FileLock? = null
        try {
            raf = java.io.RandomAccessFile(lockFile, "rw")
            lock = runCatching { raf.channel.lock() }.getOrNull()
            return block()
        } finally {
            runCatching { lock?.release() }; runCatching { raf?.close() }
        }
    }

    @Synchronized
    fun write(
        context: Context, running: Boolean, error: String? = null,
        step: String? = null, session: String? = null
    ) {
        runCatching { withFileLock(context) {
            // tmp 名带 pid+线程：主进程与 :singbox 进程共用同一 tmp 名会互相覆盖/抢 rename，
            // 状态可能丢失（主界面误判超时）。rename 在同目录内是原子的，读者只看到完整文件。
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
                // 极少数文件系统 rename 失败时直写兜底
                file(context).writeText(tmp.readText()); tmp.delete()
            }
        } }
    }

    fun read(context: Context): State? = runCatching { withFileLock(context) {
        val f = file(context)
        if (!f.exists()) return@withFileLock null
        val map = f.readLines().mapNotNull {
            val i = it.indexOf('=')
            if (i > 0) it.substring(0, i) to it.substring(i + 1) else null
        }.toMap()
        State(
            running = map["running"] == "true",
            error = map["error"]?.takeIf { it.isNotBlank() },
            ts = map["ts"]?.toLongOrNull() ?: 0L,
            step = map["step"]?.takeIf { it.isNotBlank() },
            session = map["session"]?.takeIf { it.isNotBlank() }
        )
    } }.getOrNull()
}
