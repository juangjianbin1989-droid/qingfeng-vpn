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

    fun init(context: Context) {
        if (logFile == null) logFile = File(context.filesDir, "core.log")
    }

    @Synchronized
    fun add(msg: String) {
        val f = logFile ?: return
        runCatching {
            // 跨进程文件锁：主进程与 :singbox 同时写/轮转不互相截断
            java.io.RandomAccessFile(f, "rw").use { raf ->
                val lock = runCatching { raf.channel.lock() }.getOrNull()
                try {
                    if (raf.length() > 512 * 1024) {
                        val tail = f.readLines().takeLast(400)
                        raf.setLength(0); raf.seek(0)
                        raf.write((tail.joinToString("\n") + "\n").toByteArray())
                    }
                    val t = SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault()).format(Date())
                    raf.seek(raf.length())
                    raf.write("$t  $msg\n".toByteArray())
                } finally { runCatching { lock?.release() } }
            }
        }
    }

    /** 最新在前 */
    fun read(context: Context): List<String> {
        init(context)
        val f = logFile ?: return emptyList()
        return runCatching {
            if (f.exists()) f.readLines().filter { it.isNotBlank() }.asReversed() else emptyList()
        }.getOrDefault(emptyList())
    }

    @Synchronized
    fun clear(context: Context) {
        init(context)
        val f = logFile ?: return
        runCatching {
            java.io.RandomAccessFile(f, "rw").use { raf ->
                val lock = runCatching { raf.channel.lock() }.getOrNull()
                try { raf.setLength(0) } finally { runCatching { lock?.release() } }
            }
        }
    }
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

    @Synchronized
    fun write(
        context: Context, running: Boolean, error: String? = null,
        step: String? = null, session: String? = null
    ) {
        runCatching {
            // tmp 名带 pid+线程：主进程与 :singbox 进程共用同一 tmp 名会互相覆盖/抢 rename，
            // 状态可能丢失（主界面误判超时）。rename 在同目录内是原子的，读者只看到完整文件。
            val tmp = File(context.filesDir,
                "core-state.${android.os.Process.myPid()}.${Thread.currentThread().id}.tmp")
            tmp.writeText(
                "ts=${System.currentTimeMillis()}\nrunning=$running\n" +
                    "error=${(error ?: "").replace("\n", " ")}\nstep=${(step ?: "").replace("\n", " ")}\n" +
                    "session=${(session ?: "").replace("\n", " ")}\npid=${android.os.Process.myPid()}\n"
            )
            if (!tmp.renameTo(file(context))) {
                // 极少数文件系统 rename 失败时直写兜底
                file(context).writeText(tmp.readText()); tmp.delete()
            }
        }
    }

    fun read(context: Context): State? = runCatching {
        val f = file(context)
        if (!f.exists()) return null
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
    }.getOrNull()
}
