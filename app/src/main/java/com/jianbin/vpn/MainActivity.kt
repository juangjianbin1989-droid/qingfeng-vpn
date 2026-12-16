package com.jianbin.vpn

import android.app.Activity
import android.app.AlertDialog
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Typeface
import android.content.res.ColorStateList
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.widget.*
import com.google.zxing.BinaryBitmap
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.StringReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.NetworkInterface
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import kotlin.concurrent.thread

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        // exported 接收器只认系统开机广播（审查#4）：其他 action 的显式
        // Intent 一律忽略，BOOT_COMPLETED 是受保护广播只有系统能发
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val prefs = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)
        if (prefs.getBoolean("bootConnect", false))
            runCatching { context.startActivity(Intent(context, MainActivity::class.java)
                .setAction(ControlAuth.ACTION_CONNECT)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK).putExtra("connectOnly", true)
                .putExtra(ControlAuth.EXTRA_TOKEN, ControlAuth.token(context))) }
                .onFailure { CoreLog.init(context); CoreLog.add("开机自启失败（系统拦截后台启动）：${it.message}") }
    }
}

object LogStore {
    val lines = mutableListOf<String>()
    @Synchronized fun add(msg: String) {
        val t = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
        lines.add(0, "$t  $msg")
        while (lines.size > 300) lines.removeAt(lines.lastIndex)
        CoreLog.add(msg)
    }
}

class MainActivity : Activity() {
    private lateinit var prefs: SharedPreferences
    private lateinit var backend: GoBackend
    private lateinit var content: LinearLayout
    private lateinit var navBar: LinearLayout
    private var tab = 0
    private var nodes: MutableList<NodeConfig> = mutableListOf()
    private var selectedId: String? = null
    private var connected = false
    private var connecting = false
    private var since = 0L
    private var rx = 0L; private var tx = 0L
    private var lastRx = 0L; private var lastTx = 0L
    private var groupFilter = "全部"
    private val expandedSubs = mutableSetOf<String>()
    private var statsPeriod = TrafficStats.Period.TODAY
    private var statsGroup = TrafficStats.GroupBy.HOST
    private var logFilter = "全部"
    private var testing = false
    private var speedTesting = false
    private var subUpdating = false
    private var netRefreshing = false
    @Volatile private var manualDisconnect = false
    private var connectedNodeId: String? = null
    @Volatile private var attemptId = 0
    /** 断开/故障转移停止进行中：ticker 与隧道回调在此期间不对账、不重连 */
    @Volatile private var disconnecting = false
    /** 断开未确认：已清 connected，ticker 持续对账真实状态（仍运行则恢复显示） */
    @Volatile private var disconnectUnconfirmed = false
    /** WireGuard 本轮 attempt 是否已获准 UP：取消后迟到的 UP 回调不得置 connected */
    @Volatile private var wgUpAllowedAttempt = -1
    /** 本会话 mixed 入口随机凭据（审查#1）：探测/测速带认证，断开后作废 */
    @Volatile private var mixedUser = ""
    @Volatile private var mixedPassword = ""
    private val wgLock = Any()
    private val nodesLock = Any()
    @Volatile private var probing = false
    private var probeFailCount = 0
    private var lastProbeAt = 0L
    private var reconnectAttempts = 0
    private var pendingRx = 0L; private var pendingTx = 0L
    private var lastTrafficFlush = 0L
    private companion object {
        const val PROBE_INTERVAL_MS = 60_000L
        const val WG_HANDSHAKE_MAX_AGE_MS = 180_000L
        const val TRAFFIC_FLUSH_MS = 10_000L
        const val EVENT_SHOW_MAX = 100
        const val DAY_MS = 86_400_000L
        const val POWER_DP = 96
        const val DNS_OFF_IDX = 9
        const val TICK_SLOW_MS = 5000L
        const val RECONNECT_MAX_DELAY_SEC = 60L
        const val STARTING_FRESH_MS = 50_000L
    }
    private var scrollView: ScrollView? = null
    private var draftConfig = ""
    private var draftSubUrl: String? = null
    private var draftRuleTest = ""
    // Surge风活动卡：速率采样（每秒一格，60格）
    private val rateSamples = mutableListOf<Pair<Long, Long>>()
    private var downRate = 0L; private var upRate = 0L
    private var peakDown = 0L; private var peakUp = 0L
    private var durationTv: TextView? = null
    private var downTv: TextView? = null
    private var upTv: TextView? = null
    private var peakTv: TextView? = null
    private var chartView: View? = null
    private val handler = Handler(Looper.getMainLooper())
    private val tunnel = object : Tunnel {
        override fun getName() = "qingfeng"
        override fun onStateChange(newState: Tunnel.State) {
            // attemptId 把关：取消/断开后迟到的 UP 回调不能把界面置回已连接
            if (newState == Tunnel.State.UP &&
                (manualDisconnect || disconnecting || wgUpAllowedAttempt != attemptId)) {
                LogStore.add("忽略过期 WireGuard UP 回调（连接已取消）")
                return
            }
            val was = connected
            connected = newState == Tunnel.State.UP
            if (!connected) connectedNodeId = null
            LogStore.add("隧道状态：$newState")
            runOnUiThread {
                syncExternalState(); render()
                if (was && !connected && !manualDisconnect && !disconnecting &&
                    prefs.getBoolean("killSwitch", false) && !connecting) {
                    scheduleReconnect("WireGuard隧道断开")
                }
            }
        }
    }
    private val ticker = object : Runnable {
        @Suppress("LongMethod", "ComplexCondition", "CyclomaticComplexMethod")
        override fun run() {
            // 断开未确认后的持续对账：真实状态仍运行则恢复已连接显示（可再次断开），
            // 已停止则解除未确认标记；不能清掉 connected 后就假装断开成功
            if (disconnectUnconfirmed && !connecting && !disconnecting) {
                val wgUp = runCatching { backend.getState(tunnel) == Tunnel.State.UP }
                    .getOrDefault(false)
                val coreUp = CoreState.read(this@MainActivity)?.isAlive() == true
                if (!wgUp && !coreUp) {
                    disconnectUnconfirmed = false
                    LogStore.add("断开对账：隧道已确认停止")
                    syncExternalState(); render()
                } else if (!connected) {
                    connected = true
                    LogStore.add("断开对账：隧道仍在运行，恢复已连接状态，请再次断开")
                    toast("隧道仍在运行，断开未成功，请再次点断开")
                    syncExternalState(); render()
                }
            }
            // 真实状态对账：核心死亡/授权收回后界面不能假装已连接
            // （manualDisconnect 不再阻断对账，只用 disconnecting 覆盖停止进行中窗口）
            // 孤儿核心：界面未连接但核心仍存活（进程重建/状态丢失），
            // 恢复已连接显示供用户断开，不假装没在跑
            val orphanCore = !connected && !connecting && !disconnecting &&
                CoreState.read(this@MainActivity)?.isAlive() == true
            if (orphanCore) {
                connected = true; disconnectUnconfirmed = true
                LogStore.add("对账：发现核心仍在运行（孤儿会话），恢复已连接状态，可点断开")
                toast("核心仍在运行，已恢复状态，可点断开")
                syncExternalState(); render()
            }
            if (connected && !connecting && !disconnecting && !disconnectUnconfirmed &&
                connectedNodeId != null) {
                val proto = nodes.firstOrNull { it.id == connectedNodeId }?.protocol
                // proto=null（节点已被删/订阅冲掉）：两边都查，不误判死亡
                val alive = when (proto) {
                    "wireguard" -> runCatching {
                        backend.getState(tunnel) == Tunnel.State.UP }.getOrDefault(false)
                    null -> runCatching {
                        backend.getState(tunnel) == Tunnel.State.UP }.getOrDefault(false) ||
                        CoreState.read(this@MainActivity)?.isAlive() == true
                    else -> CoreState.read(this@MainActivity)?.isAlive() == true
                }
                if (!alive) {
                    if (!manualDisconnect && prefs.getBoolean("killSwitch", false)) {
                        connected = false; connectedNodeId = null
                        syncExternalState()
                        scheduleReconnect("隧道断开")
                    } else {
                        LogStore.add("隧道已断开（核心停止或授权被收回）")
                        toast("连接已断开")
                        connected = false; connectedNodeId = null
                        syncExternalState(); render()
                    }
                }
            }
            if (connected && nodes.firstOrNull { it.id == connectedNodeId }?.protocol == "wireguard") {
                runCatching {
                    val st = backend.getStatistics(tunnel)
                    var r = 0L; var t = 0L
                    st.peers().forEach { p -> st.peer(p)?.let { r += it.rxBytes; t += it.txBytes } }
                    downRate = (r - lastRx).coerceAtLeast(0); upRate = (t - lastTx).coerceAtLeast(0)
                    addTraffic(r - lastRx, t - lastTx); lastRx = r; lastTx = t; rx = r; tx = t
                }
            } else if (connected) {
                // sing-box runs in :singbox process under same UID; TrafficStats UID
                // counters include core traffic (approx, includes app itself)
                runCatching {
                    val uid = android.os.Process.myUid()
                    val r = android.net.TrafficStats.getUidRxBytes(uid)
                    val t = android.net.TrafficStats.getUidTxBytes(uid)
                    if (r >= 0 && t >= 0) {
                        if (lastRx == 0L && lastTx == 0L) { lastRx = r; lastTx = t }
                        downRate = (r - lastRx).coerceAtLeast(0); upRate = (t - lastTx).coerceAtLeast(0)
                        addTraffic(r - lastRx, t - lastTx); lastRx = r; lastTx = t; rx = r; tx = t
                    }
                }
            } else { downRate = 0; upRate = 0 }
            if (connected) {
                rateSamples.add(downRate to upRate)
                while (rateSamples.size > 60) rateSamples.removeAt(0)
                peakDown = maxOf(peakDown, downRate); peakUp = maxOf(peakUp, upRate)
            }
            // 运行期探活：60 秒一次。sing-box 经 mixed 入口探测，
            // 连续 2 次失败故障转移；WireGuard 看握手年龄判死
            if (connected && !connecting && !disconnecting && !probing &&
                System.currentTimeMillis() - lastProbeAt > PROBE_INTERVAL_MS) {
                lastProbeAt = System.currentTimeMillis()
                val probeNode = nodes.firstOrNull { it.id == connectedNodeId }
                if (probeNode != null) {
                    probing = true
                    val myAttempt = attemptId
                    thread {
                        val ok = if (probeNode.protocol == "wireguard") {
                            val hs = runCatching {
                                val st = backend.getStatistics(tunnel)
                                st.peers().maxOfOrNull { peer ->
                                    st.peer(peer)?.latestHandshakeEpochMillis() ?: 0L
                                } ?: 0L
                            }.getOrDefault(0L)
                            // 握手超过 180 秒未更新且连接已超 180 秒判死
                            hs > 0 && System.currentTimeMillis() - hs < WG_HANDSHAKE_MAX_AGE_MS ||
                                System.currentTimeMillis() - since < WG_HANDSHAKE_MAX_AGE_MS
                        } else probeProxy()
                        runOnUiThread {
                            probing = false
                            if (myAttempt != attemptId || !connected ||
                                manualDisconnect || disconnecting) return@runOnUiThread
                            if (ok) probeFailCount = 0 else {
                                probeFailCount++
                                LogStore.add("运行期探活失败（第${probeFailCount}次）")
                                if (probeFailCount >= 2) {
                                    probeFailCount = 0
                                    connected = false
                                    failoverOrStop(probeNode, emptySet(),
                                        myAttempt, "运行期探活连续失败")
                                }
                            }
                        }
                    }
                }
            }
            if (connected &&
                nodes.firstOrNull { it.id == connectedNodeId }?.protocol == "wireguard")
                prefs.edit().putLong("wgHeartbeatAt",
                    System.currentTimeMillis()).apply()
            if (System.currentTimeMillis() - lastTrafficFlush > TRAFFIC_FLUSH_MS)
                flushTraffic()
            if (tab == 0 && connected) updateHomeLive()
            // 后台/非首页降频：首页连接中 1 秒，其余 5 秒
            handler.postDelayed(this, if (connected && tab == 0) 1000 else TICK_SLOW_MS)
        }
    }

    // ---- 主题（参考图：浅色柔和渐变大卡片；可切深色）----
    // 设计令牌 v3.6 文字细化（参考悦通）：字阶 20·15.5·14·12.5·11.5 / 字重550·500·450·400 / 主字深灰不用纯黑 / 圆角24·16
    private val dark get() = when (prefs.getString("themeMode", "system")) {
        "dark" -> true; "light" -> false
        else -> (resources.configuration.uiMode and
            android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES }
    private val cardBg get() = if (dark) Color.parseColor("#161E2E") else Color.WHITE
    private val ink get() = if (dark) Color.parseColor("#D9E1EC") else Color.parseColor("#1F2937")  // 深灰不用纯黑；深色降亮不刺眼
    private val sub get() = if (dark) Color.parseColor("#94A3B8") else Color.parseColor("#6B7280")
    private val faint get() = if (dark) Color.parseColor("#64748B") else Color.parseColor("#9CA3AF")
    private val hairline get() = if (dark) Color.parseColor("#26314A") else Color.parseColor("#EAECF0")
    private val fillBg get() = if (dark) Color.parseColor("#101827") else Color.parseColor("#F2F4F7")
    private val selBg get() = if (dark) Color.parseColor("#17365E") else Color.parseColor("#E3EEFD")
    private val blue = Color.parseColor("#007AFF")
    private val green = Color.parseColor("#12B76A")
    private val amber = Color.parseColor("#F79009")
    private val red = Color.parseColor("#F04438")
    private val chipBg get() = if (dark) Color.parseColor("#1D2A44") else Color.parseColor("#EEF2F7")
    private val tileTints = listOf("#FFF4E5", "#E3EEFD", "#E6F7EE", "#FDE8F3", "#EFE9FD", "#FDECEA")
    private val tileTintsDark = listOf("#3A2C17", "#17365E", "#123528", "#3A1E2E", "#2A2145", "#3A201E")
    private val tileAccents = listOf("#DC8A03", "#007AFF", "#12B76A", "#DD5FA2", "#7C6BD9", "#E5534B")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = getSharedPreferences("vpn", MODE_PRIVATE)
        CoreLog.init(this)
        backend = GoBackend(applicationContext)
        nodes = loadNodes().toMutableList()
        selectedId = prefs.getString("selected", null)
        // 进程重建后恢复连接状态（磁贴/小组件/通知栏切换依赖它）
        since = prefs.getLong("connectSince", 0)
        connectedNodeId = prefs.getString("connectedNodeId", null)
        // 按连接节点协议对账真实状态：WG 看隧道、sing-box 看核心心跳，不能串台；
        // 断开未确认时 flag 已清但隧道仍运行，也要恢复显示而不是假装已断开
        val savedProto = nodes.firstOrNull { it.id == connectedNodeId }?.protocol
        val realUp = when (savedProto) {
            "wireguard" -> runCatching { backend.getState(tunnel) == Tunnel.State.UP }
                .getOrDefault(false)
            null -> false
            else -> CoreState.read(this@MainActivity)?.isAlive() == true
        }
        connected = realUp && connectedNodeId != null
        if (connected && !prefs.getBoolean("connectedFlag", false)) {
            disconnectUnconfirmed = true
            LogStore.add("恢复对账：隧道仍在运行（上次断开未确认）")
        }
        if (!connected) connectedNodeId = null
        applyNetworkModePref()
        buildRoot()
        handler.post(ticker)
        maybeAutoUpdateSubscription()
        handleIntent(intent, delay = 400)
        syncExternalState()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent, delay = 0)
    }
    /** 处理外部意图后立即消费 extra，旋转/重建不重复执行。
     *  操控校验（审查#4）：MainActivity exported，其他 App 可发显式 Intent；
     *  控制动作必须 action 与 extra 对应且带本机随机令牌，否则忽略。 */
    @Suppress("CyclomaticComplexMethod", "ComplexCondition")
    private fun handleIntent(intent: Intent?, delay: Long) {
        val toggle = intent?.getBooleanExtra("toggle", false) == true
        val connectOnly = intent?.getBooleanExtra("connectOnly", false) == true
        val disconnect = intent?.getBooleanExtra("disconnect", false) == true
        val action = intent?.action
        val authorized = ControlAuth.isAuthorized(this, intent)
        intent?.removeExtra("toggle"); intent?.removeExtra("connectOnly")
        intent?.removeExtra("disconnect"); intent?.removeExtra(ControlAuth.EXTRA_TOKEN)
        if ((toggle || connectOnly || disconnect) && !authorized) {
            LogStore.add("忽略未授权的外部操控 Intent（action=$action）")
            return
        }
        if (toggle && action == ControlAuth.ACTION_TOGGLE)
            handler.postDelayed({ toggle() }, delay)
        if (connectOnly && action == ControlAuth.ACTION_CONNECT)
            handler.postDelayed({ if (!connected && !connecting && !disconnecting) toggle() }, delay)
        if (disconnect && action == ControlAuth.ACTION_DISCONNECT)
            handler.postDelayed({
                if (disconnecting) manualDisconnect = true
                else if (connected || connecting) disconnect()
            }, delay)
    }
    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        flushTraffic()
        super.onDestroy()
    }

    /** 断线重连退避：1/2/4/8…上限60秒；自动重连不弹 VPN 授权框 */
    private fun scheduleReconnect(reason: String) {
        if (manualDisconnect || disconnecting || connecting) return
        val delaySec = minOf(RECONNECT_MAX_DELAY_SEC, 1L shl minOf(reconnectAttempts, 6))
        reconnectAttempts++
        LogStore.add("断线重连：$reason，${delaySec}秒后重试（第${reconnectAttempts}次）")
        toast("连接断开，${delaySec}秒后重连")
        handler.postDelayed({
            val idle = !connected && !connecting && !disconnecting
            if (!manualDisconnect && idle) doConnect(auto = true)
        }, delaySec * 1000)
    }

    private fun buildRoot() {
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
            background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                if (dark) intArrayOf(Color.parseColor("#0A0F1A"), Color.parseColor("#101827"), Color.parseColor("#0A0F1A"))
                else intArrayOf(Color.parseColor("#E7EEF8"), Color.parseColor("#ECEAF4"), Color.parseColor("#F4F5F7"))) }
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this).apply { isFillViewport = true; addView(content) }
        scrollView = scroll
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        navBar = bottomNav()
        val navWrap = LinearLayout(this).apply { setPadding(dp(16), dp(4), dp(16), dp(16)); addView(navBar, LinearLayout.LayoutParams(-1, -2)) }
        root.addView(navWrap)
        setContentView(root)
        render()
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun selected() = nodes.firstOrNull { it.id == selectedId } ?: nodes.firstOrNull()
    private fun mode(): ProxyMode = runCatching { ProxyMode.valueOf(prefs.getString("mode", "RULE")!!) }.getOrDefault(ProxyMode.RULE)

    // ---------- 存储 ----------
    private fun saveNodes() {
        // 快照+锁：测速线程改 latency 与主线程增删节点并发时不写坏/不丢
        val snapshot = synchronized(nodesLock) { nodes.toList() to selectedId }
        val arr = JSONArray()
        snapshot.first.forEach { n -> arr.put(JSONObject()
            .put("id", n.id).put("name", n.name).put("endpoint", n.endpoint)
            .put("config", n.configText).put("group", n.group).put("fav", n.favorite).put("remark", n.remark)
            .put("latency", n.latencyMs).put("latencyAt", n.latencyAt)
            .put("speed", n.speedMbps).put("protocol", n.protocol).put("source", n.source)) }
        prefs.edit().putString("nodes", arr.toString())
            .putString("selected", snapshot.second).apply()
    }
    private fun loadNodes(): List<NodeConfig> {
        val raw = prefs.getString("nodes", null) ?: return emptyList()
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: run {
            // 存储损坏：保留原文备份，不让后续 saveNodes 把数据清零
            prefs.edit().putString("nodesCorruptBackup", raw).apply()
            LogStore.add("节点存储损坏，已保留备份")
            return emptyList()
        }
        return (0 until arr.length()).mapNotNull { i ->
            runCatching {
                val o = arr.getJSONObject(i)
                NodeConfig(o.getString("id"), o.getString("name"), o.getString("endpoint"), o.getString("config"),
                    o.optLong("latency", -1), o.optString("group", "默认分组"), o.optBoolean("fav"),
                    o.optString("remark"), o.optDouble("speed", 0.0),
                    o.optString("protocol", "wireguard"), o.optString("source", ""),
                    o.optLong("latencyAt", 0))
            }.getOrNull()
        }
    }
    private fun customRules(): MutableList<ProxyRule> =
        (prefs.getString("customRules", "") ?: "").lines().mapNotNull { ProxyRule.parse(it.trim()) }.toMutableList()
    private fun saveRules(rules: List<ProxyRule>) =
        prefs.edit().putString("customRules", rules.joinToString("\n") { it.serialize() }).apply()
    private fun customGroups(): MutableList<PolicyGroup> =
        PolicyGroups.parse(prefs.getString("policyGroups", "") ?: "").toMutableList()
    private fun saveGroups(groups: List<PolicyGroup>) =
        prefs.edit().putString("policyGroups", PolicyGroups.serialize(groups)).apply()
    private fun allGroups(): List<PolicyGroup> = PolicyGroups.all(customGroups())
    private fun currentGroup(): PolicyGroup =
        allGroups().firstOrNull { it.name == prefs.getString("selectedGroup", "手动选择") } ?: PolicyGroups.builtins[0]
    private fun effectiveNode(tried: Set<String> = emptySet()): NodeConfig? =
        currentGroup().resolve(nodes, selectedId, prefs.getInt("rrCounter", 0), tried)

    private fun addTraffic(dr: Long, dt: Long) {
        if (dr < 0 || dt < 0 || (dr == 0L && dt == 0L)) return
        // 先攒内存，10 秒定期落盘（ticker 每秒写 prefs 太频繁）
        pendingRx += dr; pendingTx += dt
        if (System.currentTimeMillis() - lastTrafficFlush < TRAFFIC_FLUSH_MS) return
        flushTraffic()
    }
    private fun flushTraffic() {
        val dr = pendingRx; val dt = pendingTx
        pendingRx = 0; pendingTx = 0
        lastTrafficFlush = System.currentTimeMillis()
        if (dr == 0L && dt == 0L) return
        val today = SimpleDateFormat("yyyy-MM-dd", Locale.getDefault()).format(Date())
        val e = prefs.edit()
        val sameDay = prefs.getString("trafficDay", "") == today
        val newTodayRx = (if (sameDay) prefs.getLong("todayRx", 0) else 0) + dr
        val newTodayTx = (if (sameDay) prefs.getLong("todayTx", 0) else 0) + dt
        e.putString("trafficDay", today)
        e.putLong("todayRx", newTodayRx)
        e.putLong("todayTx", newTodayTx)
        e.putLong("totalRx", prefs.getLong("totalRx", 0) + dr)
        e.putLong("totalTx", prefs.getLong("totalTx", 0) + dt)
        val hist = (prefs.getString("trafficHist", "") ?: "").lines().filter { it.isNotBlank() }.toMutableList()
        val idx = hist.indexOfFirst { it.startsWith(today) }
        val dayTotal = newTodayRx + newTodayTx
        if (idx >= 0) hist[idx] = "$today $dayTotal" else hist.add("$today $dayTotal")
        e.putString("trafficHist", hist.takeLast(14).joinToString("\n"))
        val node = nodes.firstOrNull { it.id == connectedNodeId } ?: selected()
        val entry = TrafficEntry(System.currentTimeMillis(),
            node?.endpoint?.substringBeforeLast(":") ?: "未知主机",
            mode().label + " · " + currentGroup().name, networkType(), dr, dt)
        val log = (prefs.getString("trafficLog", "") ?: "").lines()
            .filter { it.isNotBlank() }.toMutableList()
        log.add(entry.serialize())
        e.putString("trafficLog", log.takeLast(2000).joinToString("\n"))
        e.apply()
    }
    private fun recordEvent(msg: String) {
        val log = (prefs.getString("eventLog", "") ?: "").lines()
            .filter { it.isNotBlank() }.toMutableList()
        log.add(EventLog.Event(System.currentTimeMillis(), EventLog.levelOf(msg), msg).serialize())
        prefs.edit().putString("eventLog", log.takeLast(500).joinToString("\n")).apply()
    }
    private fun addHistory(s: String) {
        recordEvent(s)
        val old = prefs.getString("history", "") ?: ""
        val t = SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()).format(Date())
        prefs.edit().putString("history", ("$t  $s\n" + old).lines().take(50).joinToString("\n")).apply()
    }

    // ---------- UI 组件（v2.4 字体柔和化：统一令牌） ----------
    private fun hair() = (resources.displayMetrics.density * 0.75f).toInt().coerceAtLeast(1)

    // ---------- 字体（Surge观感）：SF Pro授权不能打包进安卓，用OFL免费的Inter可变字体近似
    // wght轴=字重分级，opsz轴=光学尺寸（大字自动Display紧凑、小字Text清晰，同SF Display/Text切换）
    // 中文无字形自动回退系统字体（同iOS回退苹方）；加载失败回退系统字体不崩
    private val fontCache = mutableMapOf<String, Typeface>()
    private fun inter(weight: Int, size: Float): Typeface {
        val opsz = size.coerceIn(14f, 32f).toInt()
        return fontCache.getOrPut("$weight/$opsz") {
            runCatching {
                Typeface.Builder(assets, "fonts/InterVariable.ttf")
                    .setFontVariationSettings("'wght' $weight, 'opsz' $opsz").build()
            }.getOrNull() ?: if (weight >= 600) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
        }
    }
    /** Surge/SF式排版：字重+字距+行高随字号分级，数字等宽 */
    private fun <T : TextView> T.surgeFont(weight: Int, size: Float): T = apply {
        typeface = inter(weight, size)
        fontFeatureSettings = "tnum"  // 数字等宽，时长/速率/延迟不跳动
        letterSpacing = when {  // 柔和 tracking：大字只微微收紧、小字略放宽，不挤不硬
            size >= 24f -> -0.012f; size >= 18f -> -0.008f; size >= 16f -> -0.004f
            size >= 14f -> -0.001f; size <= 11f -> 0.012f; else -> 0.002f }
        setLineSpacing(0f, when { size >= 20f -> 1.22f; size >= 16f -> 1.32f; else -> 1.45f })
        includeFontPadding = false
    }
    /** 细字阶 v3.6（参考悦通）：品牌34→26、大数字28→24、页面标题24→20、数值20→17、
     *  节点名19→16、区块标题17→15.5、卡片标题16→15、正文15→14、次要13→12.5、标签12→11.5 */
    private fun softSize(size: Float): Float = when {
        size >= 34f -> 26f; size >= 28f -> 24f; size >= 27f -> 22f; size >= 24f -> 20f
        size >= 20f -> 17f; size >= 19f -> 16f; size >= 17f -> 15.5f; size >= 16f -> 15f
        size >= 15f -> 14f; size >= 14f -> 13.5f; size >= 13f -> 12.5f; size >= 12f -> 11.5f
        else -> size }
    private fun tv(s: String, size: Float = 15f, color: Int = ink, bold: Boolean = false): TextView =
        TextView(this).apply {
            val soft = softSize(size)
            text = s; textSize = soft; setTextColor(color)
            // 字重细化 v3.6：页面标题/大数字550半粗、卡片标题500、小标签450、正文400，不用粗黑
            surgeFont(when {
                !bold -> 400
                soft >= 20f -> 550
                soft >= 15f -> 500
                else -> 450
            }, soft)
        }
    private fun rounded(fill: Int, radius: Int, stroke: Int? = null) = GradientDrawable().apply {
        setColor(fill); cornerRadius = dp(radius).toFloat()
        if (stroke != null) setStroke(hair(), stroke)
    }
    /** 按压态：圆角裁切的水波纹 */
    private fun pressable(content: GradientDrawable, radius: Int): RippleDrawable {
        val mask = GradientDrawable().apply { setColor(Color.WHITE); cornerRadius = dp(radius).toFloat() }
        val ripple = if (dark) Color.parseColor("#2E4A75") else Color.parseColor("#C9DDF7")
        return RippleDrawable(ColorStateList.valueOf(ripple), content, mask)
    }
    private fun card(radius: Int = 24): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(cardBg, radius, hairline)
        setPadding(dp(20), dp(18), dp(20), dp(18))
        layoutParams = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) }
        elevation = dp(1).toFloat() * 0.6f
        outlineAmbientShadowColor = if (dark) Color.BLACK else Color.parseColor("#D6DEE9")
        outlineSpotShadowColor = outlineAmbientShadowColor
    }
    private fun gradCard(@Suppress("UNUSED_PARAMETER") idx: Int, radius: Int = 24) = card(radius)
    private fun whiteCard(radius: Int = 24) = card(radius)
    /** 柔和色块图标（低饱和底+小图形，不再用高饱和渐变） */
    private fun iconTile(emoji: String, idx: Int, size: Int = 56): TextView = TextView(this).apply {
        text = emoji; textSize = if (size >= 64) 21f else 18f; gravity = Gravity.CENTER; surgeFont(450, textSize)
        background = rounded(Color.parseColor((if (dark) tileTintsDark else tileTints)[idx % 6]), 16)
        layoutParams = LinearLayout.LayoutParams(dp(size), dp(size)).apply { rightMargin = dp(14) }
    }
    private fun chip(s: String, active: Boolean = false, onClick: (() -> Unit)? = null): TextView = TextView(this).apply {
        text = s; textSize = 12f; gravity = Gravity.CENTER; surgeFont(450, 12f)
        setTextColor(when { active -> blue; onClick != null -> blue; else -> sub })
        val bgd = rounded(if (active) selBg else chipBg, 999)
        background = if (onClick != null) pressable(bgd, 999) else bgd
        setPadding(dp(13), dp(7), dp(13), dp(7))
        layoutParams = LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(8); topMargin = dp(8) }
        if (onClick != null) setOnClickListener { onClick() }
    }
    private fun pillButton(s: String, primary: Boolean = true, onClick: () -> Unit): Button = Button(this).apply {
        text = s; textSize = 14.5f; isAllCaps = false; surgeFont(500, 14.5f)
        setTextColor(if (primary) Color.WHITE else ink)
        background = pressable(if (primary) rounded(blue, 16) else rounded(cardBg, 16, hairline), 16)
        elevation = 0f; stateListAnimator = null
        layoutParams = LinearLayout.LayoutParams(-1, dp(50)).apply { bottomMargin = dp(12) }
        setOnClickListener { onClick() }
    }
    private fun input(hint: String, multi: Boolean = false): EditText = EditText(this).apply {
        this.hint = hint; setHintTextColor(faint); setTextColor(ink); textSize = 14f; surgeFont(400, 14f)
        background = rounded(fillBg, 16, hairline)
        setPadding(dp(14), dp(11), dp(14), dp(11))
        if (multi) { minLines = 5; gravity = Gravity.TOP; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE }
        layoutParams = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) }
    }
    private fun EditText.watch(onChange: (String) -> Unit) {
        addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(e: Editable?) { onChange(e?.toString() ?: "") }
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })
    }
    private fun rowOf(vararg views: View): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        views.forEach { addView(it) }
    }
    private fun spacer(h: Int = 8) = Space(this).apply { layoutParams = LinearLayout.LayoutParams(-1, dp(h)) }
    private fun sectionTitle(s: String) = tv(s, 17f, ink, true).apply {
        setPadding(dp(2), dp(10), 0, dp(8)) }
    /** 空状态：居中色块+标题+说明 */
    private fun emptyCard(title: String, desc: String, onClick: (() -> Unit)? = null): LinearLayout = whiteCard().apply {
        gravity = Gravity.CENTER_HORIZONTAL
        if (onClick != null) { background = pressable(rounded(cardBg, 24, hairline), 24); setOnClickListener { onClick() } }
        setPadding(dp(24), dp(28), dp(24), dp(28))
        addView(iconTile("○", 1, 56).apply {
            (layoutParams as LinearLayout.LayoutParams).rightMargin = 0; setTextColor(faint) })
        addView(spacer(12))
        addView(tv(title, 16f, ink, true).apply { gravity = Gravity.CENTER })
        addView(spacer(4))
        addView(tv(desc, 13f, sub).apply { gravity = Gravity.CENTER })
    }

    /** 线性图标（统一1.8dp线宽、圆头），替代字形/emoji图标，杜绝方框 */
    private inner class IconView(val kind: String, val tint: Int, val iconDp: Int = 24) : View(this@MainActivity) {
        override fun onMeasure(w: Int, h: Int) = setMeasuredDimension(dp(iconDp), dp(iconDp))
        override fun onDraw(canvas: android.graphics.Canvas) {
            val u = width / 24f
            val p = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = tint; style = Paint.Style.STROKE
                strokeWidth = 1.8f * u; strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND }
            fun line(x1: Float, y1: Float, x2: Float, y2: Float) =
                canvas.drawLine(x1 * u, y1 * u, x2 * u, y2 * u, p)
            fun circle(cx: Float, cy: Float, r: Float, fill: Boolean = false) {
                if (fill) { val q = Paint(p).apply { style = Paint.Style.FILL }; canvas.drawCircle(cx * u, cy * u, r * u, q) }
                else canvas.drawCircle(cx * u, cy * u, r * u, p) }
            fun rrect(l: Float, t: Float, r: Float, b: Float, rad: Float) =
                canvas.drawRoundRect(RectF(l * u, t * u, r * u, b * u), rad * u, rad * u, p)
            when (kind) {
                "home" -> { rrect(4f, 4f, 11f, 11f, 2f); rrect(13f, 4f, 20f, 11f, 2f)
                    rrect(4f, 13f, 11f, 20f, 2f); rrect(13f, 13f, 20f, 20f, 2f) }
                "sliders" -> { line(4f, 7f, 20f, 7f); line(4f, 12f, 20f, 12f); line(4f, 17f, 20f, 17f)
                    circle(9f, 7f, 2.2f, true); circle(15f, 12f, 2.2f, true); circle(8f, 17f, 2.2f, true)
                    val q = Paint(p).apply { color = cardBg }
                    canvas.drawCircle(9f * u, 7f * u, 2.2f * u, q.apply { style = Paint.Style.STROKE }) }
                "globe" -> { circle(12f, 12f, 8.5f); line(3.5f, 12f, 20.5f, 12f)
                    val path = Path().apply {
                        moveTo(12f * u, 3.5f * u); cubicTo(8.8f * u, 7f * u, 8.8f * u, 17f * u, 12f * u, 20.5f * u)
                        moveTo(12f * u, 3.5f * u); cubicTo(15.2f * u, 7f * u, 15.2f * u, 17f * u, 12f * u, 20.5f * u) }
                    canvas.drawPath(path, p) }
                "plus" -> { line(12f, 5f, 12f, 19f); line(5f, 12f, 19f, 12f) }
                "dots" -> { circle(5f, 12f, 1.6f, true); circle(12f, 12f, 1.6f, true); circle(19f, 12f, 1.6f, true) }
                "power" -> { line(12f, 3.5f, 12f, 11f)
                    canvas.drawArc(RectF(5.5f * u, 5.5f * u, 18.5f * u, 18.5f * u), -55f, 290f, false, p) }
                "refresh" -> { canvas.drawArc(RectF(4.5f * u, 4.5f * u, 19.5f * u, 19.5f * u), -60f, 300f, false, p)
                    val path = Path().apply { moveTo(19.8f * u, 3.6f * u); lineTo(19.6f * u, 8.4f * u); lineTo(15f * u, 7.4f * u) }
                    canvas.drawPath(path, p) }
                "check" -> { val path = Path().apply { moveTo(5f * u, 12.5f * u); lineTo(10f * u, 17.5f * u); lineTo(19f * u, 6.5f * u) }
                    canvas.drawPath(path, p) }
                "wind" -> { // 清风标志：三道流线+回旋
                    val a = Path().apply { moveTo(3f*u,9f*u); lineTo(14.5f*u,9f*u)
                        cubicTo(17.5f*u,9f*u,17.5f*u,5.2f*u,14.8f*u,5.2f*u); cubicTo(12.8f*u,5.2f*u,12.2f*u,6.8f*u,12.8f*u,8f*u) }
                    val b = Path().apply { moveTo(3f*u,13.5f*u); lineTo(18f*u,13.5f*u)
                        cubicTo(21f*u,13.5f*u,21f*u,17.6f*u,18.2f*u,17.6f*u); cubicTo(16.2f*u,17.6f*u,15.6f*u,15.9f*u,16.3f*u,14.6f*u) }
                    val c = Path().apply { moveTo(3f*u,18f*u); lineTo(10f*u,18f*u) }
                    canvas.drawPath(a,p); canvas.drawPath(b,p); canvas.drawPath(c,p) }
                "moon" -> { val path = Path().apply { moveTo(19.5f*u,14.5f*u)
                        cubicTo(15f*u,15.5f*u,10f*u,12f*u,9.5f*u,7f*u); cubicTo(9.3f*u,5.5f*u,9.6f*u,4.2f*u,10.2f*u,3.2f*u)
                        cubicTo(5.8f*u,5f*u,3.8f*u,9f*u,4.8f*u,13.5f*u); cubicTo(6f*u,18.5f*u,11.5f*u,21f*u,16f*u,19.8f*u)
                        cubicTo(17.8f*u,19.3f*u,19.2f*u,18.2f*u,20.2f*u,16.8f*u); cubicTo(19.9f*u,16f*u,19.7f*u,15.2f*u,19.5f*u,14.5f*u); close() }
                    canvas.drawPath(path,p) }
                "compass" -> { circle(12f,12f,8.5f)
                    val path = Path().apply { moveTo(15.5f*u,8.5f*u); lineTo(13.4f*u,13.4f*u); lineTo(8.5f*u,15.5f*u); lineTo(10.6f*u,10.6f*u); close() }
                    canvas.drawPath(path,p) }
                "shield" -> { val path = Path().apply { moveTo(12f*u,3.5f*u); lineTo(19f*u,6f*u)
                        cubicTo(19f*u,12f*u,16.5f*u,17.5f*u,12f*u,20.5f*u)
                        cubicTo(7.5f*u,17.5f*u,5f*u,12f*u,5f*u,6f*u); close() }
                    canvas.drawPath(path,p)
                    val chk = Path().apply { moveTo(9f*u,12f*u); lineTo(11.2f*u,14.2f*u); lineTo(15.2f*u,9.8f*u) }
                    canvas.drawPath(chk,p) }
                "clock" -> { circle(12f,12f,8.5f); line(12f,7.5f,12f,12f); line(12f,12f,15.5f,13.8f) }
                "chart" -> { line(4f,4f,4f,20f); line(4f,20f,20f,20f)
                    line(8.5f,16.5f,8.5f,11f); line(12.5f,16.5f,12.5f,7.5f); line(16.5f,16.5f,16.5f,13f) }
                "list" -> { line(9f,6f,20f,6f); line(9f,12f,20f,12f); line(9f,18f,20f,18f)
                    circle(4.8f,6f,1.3f,true); circle(4.8f,12f,1.3f,true); circle(4.8f,18f,1.3f,true) }
                "wifi" -> { canvas.drawArc(RectF(3f*u,5f*u,21f*u,23f*u),215f,110f,false,p)
                    canvas.drawArc(RectF(6.2f*u,8.2f*u,17.8f*u,19.8f*u),215f,110f,false,p)
                    circle(12f,17.8f,1.5f,true) }
                "bolt" -> { val path = Path().apply { moveTo(13f*u,2.8f*u); lineTo(5.5f*u,13.5f*u); lineTo(11f*u,13.5f*u)
                        lineTo(9.8f*u,21.2f*u); lineTo(18.5f*u,10.2f*u); lineTo(12.8f*u,10.2f*u); close() }
                    canvas.drawPath(path,p) }
                "sort" -> { line(8f,4.5f,8f,19f); val a=Path().apply{moveTo(4.8f*u,16f*u);lineTo(8f*u,19.5f*u);lineTo(11.2f*u,16f*u)}; canvas.drawPath(a,p)
                    line(16f,19.5f,16f,5f); val b=Path().apply{moveTo(12.8f*u,8f*u);lineTo(16f*u,4.5f*u);lineTo(19.2f*u,8f*u)}; canvas.drawPath(b,p) }
                "trash" -> { line(4f,6.5f,20f,6.5f); line(9.5f,6.5f,9.5f,4f); line(14.5f,6.5f,14.5f,4f); line(9.5f,4f,14.5f,4f)
                    val path=Path().apply{moveTo(6f*u,6.5f*u);lineTo(7f*u,20f*u);lineTo(17f*u,20f*u);lineTo(18f*u,6.5f*u)}; canvas.drawPath(path,p)
                    line(10f,10.5f,10.4f,16.5f); line(14f,10.5f,13.6f,16.5f) }
                "star" -> { val path=Path().apply{ moveTo(12f*u,3.8f*u); lineTo(14.6f*u,9.2f*u); lineTo(20.4f*u,9.9f*u)
                        lineTo(16.1f*u,13.9f*u); lineTo(17.3f*u,19.6f*u); lineTo(12f*u,16.7f*u); lineTo(6.7f*u,19.6f*u)
                        lineTo(7.9f*u,13.9f*u); lineTo(3.6f*u,9.9f*u); lineTo(9.4f*u,9.2f*u); close() }
                    canvas.drawPath(path,p) }
                "image" -> { rrect(3.5f,5f,20.5f,19f,2.5f); circle(8.8f,10f,1.7f)
                    val path=Path().apply{moveTo(4.5f*u,17.5f*u);lineTo(9.5f*u,12.8f*u);lineTo(13f*u,15.8f*u);lineTo(15.8f*u,13.2f*u);lineTo(19.5f*u,17.5f*u)}
                    canvas.drawPath(path,p) }
                "copy" -> { rrect(8.5f,8.5f,20f,20f,2.5f)
                    val path=Path().apply{moveTo(15.5f*u,8.5f*u);lineTo(15.5f*u,6f*u);cubicTo(15.5f*u,4.6f*u,14.4f*u,3.5f*u,13f*u,3.5f*u)
                        lineTo(6.5f*u,3.5f*u);cubicTo(5.1f*u,3.5f*u,4f*u,4.6f*u,4f*u,6f*u);lineTo(4f*u,13f*u)
                        cubicTo(4f*u,14.4f*u,5.1f*u,15.5f*u,6.5f*u,15.5f*u);lineTo(8.5f*u,15.5f*u)}
                    canvas.drawPath(path,p) }
                "download" -> { line(12f,3.5f,12f,15f)
                    val a=Path().apply{moveTo(6.8f*u,10.2f*u);lineTo(12f*u,15.4f*u);lineTo(17.2f*u,10.2f*u)}; canvas.drawPath(a,p)
                    val b=Path().apply{moveTo(4f*u,16.5f*u);lineTo(4f*u,18.5f*u);cubicTo(4f*u,19.9f*u,5.1f*u,21f*u,6.5f*u,21f*u)
                        lineTo(17.5f*u,21f*u);cubicTo(18.9f*u,21f*u,20f*u,19.9f*u,20f*u,18.5f*u);lineTo(20f*u,16.5f*u)}; canvas.drawPath(b,p) }
                "gear" -> { circle(12f,12f,3.4f)
                    for (i in 0 until 8) { val ang=Math.toRadians(i*45.0)
                        line((12+6.2*Math.cos(ang)).toFloat(),(12+6.2*Math.sin(ang)).toFloat(),
                             (12+8.4*Math.cos(ang)).toFloat(),(12+8.4*Math.sin(ang)).toFloat()) } }
                "house" -> { val path=Path().apply{moveTo(4f*u,11f*u);lineTo(12f*u,4f*u);lineTo(20f*u,11f*u)}; canvas.drawPath(path,p)
                    val b=Path().apply{moveTo(6.5f*u,9.5f*u);lineTo(6.5f*u,20f*u);lineTo(17.5f*u,20f*u);lineTo(17.5f*u,9.5f*u)}; canvas.drawPath(b,p)
                    rrect(10f,14.5f,14f,20f,1f) }
                "apps" -> { rrect(4f,4f,10.5f,10.5f,2f); rrect(13.5f,4f,20f,10.5f,2f)
                    rrect(4f,13.5f,10.5f,20f,2f); rrect(13.5f,13.5f,20f,20f,2f) }
                "pin" -> { val path=Path().apply{moveTo(12f*u,21f*u);cubicTo(12f*u,21f*u,5.5f*u,15.2f*u,5.5f*u,10f*u)
                        cubicTo(5.5f*u,6.4f*u,8.4f*u,3.5f*u,12f*u,3.5f*u);cubicTo(15.6f*u,3.5f*u,18.5f*u,6.4f*u,18.5f*u,10f*u)
                        cubicTo(18.5f*u,15.2f*u,12f*u,21f*u,12f*u,21f*u);close()}; canvas.drawPath(path,p); circle(12f,10f,2.6f) }
                "ban" -> { circle(12f,12f,8.5f); line(6f,6f,18f,18f) }
                "arrowR" -> { line(4f,12f,19f,12f); val a=Path().apply{moveTo(13.5f*u,6f*u);lineTo(19.5f*u,12f*u);lineTo(13.5f*u,18f*u)}; canvas.drawPath(a,p) }
                "chevR" -> { val a=Path().apply{moveTo(9.5f*u,5.5f*u);lineTo(16f*u,12f*u);lineTo(9.5f*u,18.5f*u)}; canvas.drawPath(a,p) }
            }
        }
    }

    /** 功能入口图标：柔和色块+线性图标，光学居中 */
    private fun iconBadge(kind: String, idx: Int, size: Int = 40): FrameLayout = FrameLayout(this).apply {
        background = rounded(Color.parseColor((if (dark) tileTintsDark else tileTints)[idx % 6]), if (size >= 56) 18 else 12)
        layoutParams = LinearLayout.LayoutParams(dp(size), dp(size)).apply { rightMargin = dp(14) }
        addView(IconView(kind, Color.parseColor(tileAccents[idx % 6]), (size * 0.58f).toInt()),
            FrameLayout.LayoutParams(-2, -2, Gravity.CENTER))
    }
    private fun bottomNav(): LinearLayout {
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = rounded(cardBg, 28, hairline)
            setPadding(dp(6), dp(6), dp(6), dp(6)); elevation = dp(3).toFloat()
            outlineAmbientShadowColor = if (dark) Color.BLACK else Color.parseColor("#CBD6E4")
            outlineSpotShadowColor = outlineAmbientShadowColor
        }
        listOf("home" to "首页", "sliders" to "配置", "globe" to "代理", "plus" to "导入", "dots" to "更多")
            .forEachIndexed { i, (icon, label) ->
            val sel = tab == i
            val cell = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL
                background = if (sel) pressable(rounded(selBg, 22), 22) else null
                setPadding(0, dp(7), 0, dp(6))
                contentDescription = label
                setOnClickListener { if (tab == i) scrollView?.smoothScrollTo(0, 0) else { tab = i; buildRoot() } }
            }
            cell.addView(IconView(icon, if (sel) blue else faint, 23))
            cell.addView(tv(label, 11f, if (sel) blue else sub, sel).apply {
                gravity = Gravity.CENTER; setPadding(0, dp(2), 0, 0) })
            bar.addView(cell, LinearLayout.LayoutParams(0, -2, 1f))
        }
        return bar
    }

    private fun render() {
        val keepY = scrollView?.scrollY ?: 0
        content.removeAllViews()
        content.setPadding(dp(20), dp(28), dp(20), dp(12))
        when (tab) { 0 -> home(); 1 -> rulesTab(); 2 -> nodesTab(); 3 -> importTab()
            5 -> statsTab(); 6 -> eventsTab(); else -> settingsTab() }
        if (keepY > 0) scrollView?.post { scrollView?.scrollTo(0, keepY) }
    }
    private fun fmtRate(bps: Long): String = when {
        bps < 1024 -> "$bps B/s"; bps < 1048576 -> "${bps / 1024} KB/s"
        else -> "%.1f MB/s".format(bps / 1048576.0)
    }
    private fun updateHomeLive() {
        val sec = ((System.currentTimeMillis() - since) / 1000).coerceAtLeast(0)
        durationTv?.text = "%02d:%02d:%02d".format(sec / 3600, sec % 3600 / 60, sec % 60)
        downTv?.text = fmtRate(downRate); upTv?.text = fmtRate(upRate)
        peakTv?.text = "峰值 ↓ ${fmtRate(peakDown)}  ↑ ${fmtRate(peakUp)}"
        chartView?.invalidate()
    }

    // ---------- 首页（Surge视觉语言：浅蓝紫底、白大圆角卡、黑粗字、蓝下载橙上传） ----------
    private fun home() {
        // 标题
        val titleRow = rowOf(
            iconBadge("wind", 1, 46),
            tv("清风", 34f, ink, true),
            Space(this).apply { layoutParams = LinearLayout.LayoutParams(0, -2, 1f) },
            tv("VPN", 13f, faint, true).apply { letterSpacing = 0.14f }
        )
        titleRow.setPadding(dp(2), dp(4), dp(2), dp(18))
        content.addView(titleRow)

        // 运行状态卡
        val status = whiteCard()
        status.orientation = LinearLayout.HORIZONTAL; status.gravity = Gravity.CENTER_VERTICAL
        val dotColor = when { connected -> green; connecting -> amber; else -> faint }
        val dot = object : View(this) {
            override fun onDraw(canvas: android.graphics.Canvas) {
                val p = Paint(Paint.ANTI_ALIAS_FLAG)
                p.color = dotColor; p.alpha = 46
                canvas.drawCircle(width / 2f, height / 2f, dp(10).toFloat(), p)
                p.alpha = 255
                canvas.drawCircle(width / 2f, height / 2f, dp(5).toFloat(), p)
            }
        }.apply { layoutParams = LinearLayout.LayoutParams(dp(24), dp(24)).apply { rightMargin = dp(12); leftMargin = dp(2) } }
        status.addView(dot)
        val stCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        durationTv = tv(when {
            connecting -> "连接中…"
            connected -> { val sec = ((System.currentTimeMillis() - since) / 1000).coerceAtLeast(0)
                "%02d:%02d:%02d".format(sec / 3600, sec % 3600 / 60, sec % 60) }
            mode() == ProxyMode.DIRECT -> "直连模式"
            else -> "未连接"
        }, 27f, ink, true)
        stCol.addView(durationTv)
        stCol.addView(tv(when {
            connected -> "运行中 · " +
                (nodes.firstOrNull { it.id == connectedNodeId }?.name
                    ?: selected()?.name ?: "") +
                " · ${mode().label} · 节点出站已验证，TUN流量以实际浏览为准"
            connecting -> "正在建立隧道…"
            mode() == ProxyMode.DIRECT -> "不走代理，点电源也不会加密"
            else -> "已停止 · ${nodes.size} 个节点 · ${mode().label}"
        }, 14f, sub))
        status.addView(stCol, LinearLayout.LayoutParams(0, -2, 1f))
        val power = FrameLayout(this).apply {
            background = pressable(GradientDrawable().apply { shape = GradientDrawable.OVAL
                setColor(when { connected -> green; connecting -> amber; else -> cardBg })
                setStroke(dp(3), when { connected -> green; connecting -> amber; else -> hairline }) }, 999)
            elevation = dp(2).toFloat()
            outlineAmbientShadowColor = if (dark) Color.BLACK else Color.parseColor("#D6DEE9")
            outlineSpotShadowColor = outlineAmbientShadowColor
            contentDescription = if (connected) "断开连接" else "一键连接"
            setOnClickListener { toggle() }
            addView(IconView("power", if (connected || connecting) Color.WHITE else sub, 44),
                FrameLayout.LayoutParams(-2, -2, Gravity.CENTER))
        }
        val powerCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL }
        powerCol.addView(power, LinearLayout.LayoutParams(dp(POWER_DP), dp(POWER_DP)))
        powerCol.addView(tv(when { connected -> "已连接 · 点按断开"
            connecting -> "连接中… · 点按取消"; else -> "已断开 · 点按连接" },
            13f, when { connected -> green; connecting -> amber; else -> sub }, true))
        val curNode = nodes.firstOrNull { it.id == connectedNodeId } ?: selected()
        if (connected && curNode != null) powerCol.addView(tv(
            curNode.name + if (curNode.latencyMs >= 0) " · ${curNode.latencyMs} ms" else "",
            12f, sub))
        status.addView(powerCol)
        content.addView(status)

        // 活动卡
        val act = whiteCard()
        act.addView(tv("活动", 17f, sub, true))
        act.addView(spacer(10))
        val rateRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val downCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        downCol.addView(tv("↓ 下载", 14f, blue, true))
        downTv = tv(fmtRate(downRate), 28f, ink, true); downCol.addView(downTv)
        val upCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        upCol.addView(tv("↑ 上传", 14f, amber, true))
        upTv = tv(fmtRate(upRate), 28f, ink, true); upCol.addView(upTv)
        rateRow.addView(downCol, LinearLayout.LayoutParams(0, -2, 1f))
        rateRow.addView(upCol, LinearLayout.LayoutParams(0, -2, 1f))
        act.addView(rateRow)
        chartView = object : View(this) {
            override fun onDraw(canvas: android.graphics.Canvas) {
                super.onDraw(canvas)
                val paint = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG)
                val midY = height / 2f
                val samples = rateSamples
                val maxV = maxOf(peakDown, peakUp, 1024L).toFloat()
                val slot = width.toFloat() / 60f
                paint.color = hairline; paint.strokeWidth = hair().toFloat()
                canvas.drawLine(0f, midY, width.toFloat(), midY, paint)
                paint.strokeWidth = dp(2).toFloat() + 1f; paint.strokeCap = android.graphics.Paint.Cap.ROUND
                for (i in 0 until 60) {
                    val x = slot * i + slot / 2
                    val smp = samples.getOrNull(i - (60 - samples.size))
                    val dH = if (smp == null) 0f else (height / 2f - dp(6)) * (smp.first / maxV)
                    val uH = if (smp == null) 0f else (height / 2f - dp(6)) * (smp.second / maxV)
                    paint.color = Color.parseColor("#2E90FA")
                    canvas.drawLine(x, midY - dp(3), x, midY - dp(3) - maxOf(dH, dp(2).toFloat()), paint)
                    paint.color = amber
                    canvas.drawLine(x, midY + dp(3), x, midY + dp(3) + maxOf(uH, dp(2).toFloat()), paint)
                }
            }
        }
        chartView!!.layoutParams = LinearLayout.LayoutParams(-1, dp(104)).apply { topMargin = dp(10); bottomMargin = dp(6) }
        act.addView(chartView)
        val axisRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        axisRow.addView(tv("-60 s", 11f, faint), LinearLayout.LayoutParams(0, -2, 1f))
        peakTv = tv("峰值 ↓ ${fmtRate(peakDown)}  ↑ ${fmtRate(peakUp)}", 11f, faint)
        axisRow.addView(peakTv)
        axisRow.addView(tv("现在", 11f, faint).apply { gravity = Gravity.END }, LinearLayout.LayoutParams(0, -2, 1f))
        act.addView(axisRow)
        act.addView(spacer(12))
        val statRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun stat(label: String, value: String): LinearLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(tv(label, 13f, sub)); addView(tv(value, 20f, ink, true))
        }
        statRow.addView(stat("节点", "${nodes.size}"), LinearLayout.LayoutParams(0, -2, 1f))
        val todayStr = SimpleDateFormat("yyyy-MM-dd", Locale.getDefault()).format(Date())
        val todayBytes = if (prefs.getString("trafficDay", "") == todayStr)
            prefs.getLong("todayRx", 0) + prefs.getLong("todayTx", 0) else 0
        statRow.addView(stat("今日流量", fmt(todayBytes)), LinearLayout.LayoutParams(0, -2, 1f))
        statRow.addView(stat("累计流量", fmt(prefs.getLong("totalRx", 0) + prefs.getLong("totalTx", 0))), LinearLayout.LayoutParams(0, -2, 1f))
        act.addView(statRow)
        if (connected && nodes.firstOrNull { it.id == connectedNodeId }?.protocol != "wireguard")
            act.addView(tv("流量按本应用UID统计（含核心进程，近似值）", 11f, sub))
        content.addView(act)

        // 网络卡
        val net = whiteCard()
        val netHead = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        netHead.addView(tv("网络", 17f, sub, true))
        netHead.addView(chip("IPv4"))
        if (prefs.getBoolean("ipv6", false)) netHead.addView(chip("IPv6"))
        netHead.addView(Space(this), LinearLayout.LayoutParams(0, -2, 1f))
        netHead.addView(FrameLayout(this).apply {
            background = pressable(rounded(Color.TRANSPARENT, 999), 999)
            layoutParams = LinearLayout.LayoutParams(dp(40), dp(40))
            addView(IconView("refresh", blue, 21), FrameLayout.LayoutParams(-2, -2, Gravity.CENTER))
            contentDescription = "刷新网络信息并测延迟"
            setOnClickListener {
                val n = selected()
                when {
                    netRefreshing -> toast("正在测延迟，稍等一下")
                    n == null -> { toast("暂无节点，先去「导入」添加") }
                    else -> { netRefreshing = true; toast("正在测延迟…")
                        thread { n.latencyMs = pingNode(n)
                            n.latencyAt = System.currentTimeMillis(); saveNodes()
                            runOnUiThread { netRefreshing = false; toast(if (n.latencyMs >= 0) "${n.name} 延迟 ${n.latencyMs} ms" else "测不到延迟，节点可能不通"); render() } } }
                }
            }
        })
        net.addView(netHead)
        net.addView(spacer(8))
        val netRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val netCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        netCol.addView(tv("网络", 13f, sub)); netCol.addView(tv(networkType(), 20f, ink, true))
        val outCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        outCol.addView(tv("出站", 13f, sub))
        outCol.addView(tv("${mode().label}  ›", 20f, ink, true))
        outCol.setOnClickListener { modeDialog() }
        netRow.addView(netCol, LinearLayout.LayoutParams(0, -2, 1f))
        netRow.addView(outCol, LinearLayout.LayoutParams(0, -2, 1f))
        net.addView(netRow)
        val line = object : View(this) {
            override fun onDraw(canvas: android.graphics.Canvas) {
                super.onDraw(canvas)
                val paint = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG)
                val y = height / 2f
                paint.strokeCap = android.graphics.Paint.Cap.ROUND
                paint.color = hairline; paint.strokeWidth = dp(3).toFloat()
                canvas.drawLine(dp(10).toFloat(), y, width - dp(10).toFloat(), y, paint)
                paint.color = blue
                canvas.drawLine(dp(10).toFloat(), y, width - dp(10).toFloat(), y, paint)
                paint.color = ink; canvas.drawCircle(dp(10).toFloat(), y, dp(6).toFloat(), paint)
                paint.color = cardBg; canvas.drawCircle(width - dp(10).toFloat(), y, dp(6).toFloat(), paint)
                paint.color = blue; paint.style = android.graphics.Paint.Style.STROKE; paint.strokeWidth = dp(2).toFloat() + 1f
                canvas.drawCircle(width - dp(10).toFloat(), y, dp(6).toFloat(), paint)
            }
        }
        line.layoutParams = LinearLayout.LayoutParams(-1, dp(36))
        net.addView(line)
        val devRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        devRow.addView(tv("设备", 13f, ink), LinearLayout.LayoutParams(0, -2, 1f))
        val lat = selected()?.latencyMs ?: -1
        devRow.addView(tv("互联网  ${if (lat >= 0) "$lat ms" else "— ms"}", 13f, sub))
        net.addView(devRow)
        net.addView(spacer(10))
        val (localIp, gateway) = localIpAndGateway()
        net.addView(tv("本地 IP  $localIp        网关  $gateway", 13f, sub))
        content.addView(net)
        val dash = whiteCard()
        dash.addView(tv("仪表盘", 17f, sub, true))
        val extIp = prefs.getString("extIpInfo", "点此检测外部IP") ?: ""
        dash.addView(tv("外部IP：$extIp", 14f, ink))
        val entries = (prefs.getString("trafficLog", "") ?: "").lines()
            .mapNotNull { TrafficEntry.parse(it) }
        val todayRows = TrafficStats.aggregate(entries, TrafficStats.Period.TODAY,
            TrafficStats.GroupBy.POLICY)
        val monthRows = TrafficStats.aggregate(entries, TrafficStats.Period.THIS_MONTH,
            TrafficStats.GroupBy.POLICY)
        dash.addView(tv("流量 今天 ${fmt(todayRows.sumOf { it.total })}" +
            " · 本月 ${fmt(monthRows.sumOf { it.total })}", 14f, sub))
        val hours = IntArray(24)
        entries.filter { System.currentTimeMillis() - it.ts < DAY_MS }
            .forEach { hours[java.util.Calendar.getInstance()
                .apply { timeInMillis = it.ts }.get(java.util.Calendar.HOUR_OF_DAY)] +=
                ((it.down + it.up) / 1048576).toInt() }
        val maxH = maxOf(1, hours.max())
        dash.addView(tv("24小时 " + hours.joinToString("") {
            " ▁▂▃▄▅▆▇█"[minOf(8, it * 8 / maxH)].toString() }, 13f, blue))
        val dohOn = (prefs.getString("doh", "") ?: "").isNotBlank()
        dash.addView(tv("DNS：${dnsLabel()} · " +
            if (dohOn) "已加密 DoH" else "未加密（设置里开加密DNS）", 13f,
            if (dohOn) green else sub))
        dash.setOnClickListener {
            toast("正在检测外部IP…")
            thread {
                val info = runCatching {
                    val conn = java.net.URL("https://ipapi.co/json/").openConnection()
                        as java.net.HttpURLConnection
                    conn.connectTimeout = 8000; conn.readTimeout = 8000
                    val body = conn.inputStream.bufferedReader().readText()
                    val j = org.json.JSONObject(body)
                    "${j.optString("ip")} · ${j.optString("country_name")} · ${j.optString("org")}"
                }.getOrDefault("检测失败，稍后再试")
                prefs.edit().putString("extIpInfo", info).apply()
                runOnUiThread { render() }
            }
        }
        content.addView(dash)

        // 当前节点
        val c = whiteCard()
        c.addView(tv("当前节点", 13f, sub, true))
        c.addView(tv(selected()?.name ?: "暂无节点，去「导入」添加", 19f, ink, true))
        c.addView(tv(selected()?.let { "${it.protocol.uppercase()} · ${it.endpoint}${if (it.latencyMs >= 0) " · ${it.latencyMs}ms" else ""}${if (it.speedMbps > 0) " · " + SpeedMath.fmtMbps(it.speedMbps) else ""}" } ?: "共 ${nodes.size} 个节点", 14f, sub))
        if (connected) c.addView(tv("本次  ↓ ${fmt(rx)}    ↑ ${fmt(tx)}", 15f, blue, true))
        c.setOnClickListener { tab = 2; buildRoot() }
        content.addView(c)
        content.addView(tv("不内置节点 · 不收集数据 · 配置只存本机", 11f, faint).apply { gravity = Gravity.CENTER })
    }
    private fun modeDialog() {
        AlertDialog.Builder(this).setTitle("出站模式")
            .setItems(ProxyMode.values().map { "${if (mode() == it) "✓ " else ""}${it.label}（${it.desc}）" }.toTypedArray()) { _, which ->
                setMode(ProxyMode.values()[which])
            }.show()
    }
    private fun networkType(): String = runCatching {
        val cm = getSystemService(ConnectivityManager::class.java)
        val caps = cm?.getNetworkCapabilities(cm.activeNetwork)
        when {
            caps == null -> "无网络"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WiFi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "蜂窝"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "以太网"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            else -> "未知"
        }
    }.getOrDefault("未知")
    private fun localIpAndGateway(): Pair<String, String> {
        var ip = "—"; var gw = "—"
        runCatching {
            val cm = getSystemService(ConnectivityManager::class.java)
            val lp = cm?.getLinkProperties(cm.activeNetwork)
            ip = lp?.linkAddresses?.firstOrNull { it.address is java.net.Inet4Address }?.address?.hostAddress ?: "—"
            gw = lp?.routes?.firstOrNull { it.isDefaultRoute && it.gateway != null }?.gateway?.hostAddress ?: "—"
        }
        if (ip == "—") runCatching {
            NetworkInterface.getNetworkInterfaces().toList()
                .flatMap { it.inetAddresses.toList() }
                .firstOrNull { it is java.net.Inet4Address && !it.isLoopbackAddress }
                ?.let { ip = it.hostAddress ?: "—" }
        }
        return ip to gw
    }

    @Suppress("ReturnCount")
private fun setMode(m: ProxyMode) {
        if (disconnecting) { toast("正在断开，稍后再切换模式"); return }
        if (mode() == m) return
        prefs.edit().putString("mode", m.name).apply()
        LogStore.add("切换模式：${m.label}")
        if (m == ProxyMode.DIRECT && connected) { disconnect(); toast("直连模式：已断开代理") }
        else if (connected || connecting) { toast("模式已切换，正在重连生效…"); reconnect(effectiveNode()) }
        render()
    }

    private fun fmt(b: Long) = when {
        b < 1024 -> "$b B"; b < 1048576 -> "%.1f KB".format(b / 1024.0)
        b < 1073741824 -> "%.1f MB".format(b / 1048576.0); else -> "%.2f GB".format(b / 1073741824.0)
    }

    // ---------- 连接 ----------
    private fun toggle() {
        // 断开进行中拒绝叠加新连接（审查#2）：旧断开线程会误杀新核心
        if (disconnecting) {
            manualDisconnect = true
            toast("正在断开，已记录断开意图，不会自动重连"); return
        }
        if (connecting) { toast("正在取消连接…"); disconnect(); return }
        if (connected) { disconnect(); return }
        if (mode() == ProxyMode.DIRECT) { toast("直连模式不走代理；要加密先切到规则或全局模式"); return }
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED) {
            runCatching { requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 1003) }
        }
        val prep = VpnService.prepare(this)
        if (prep != null) startActivityForResult(prep, 1001) else doConnect()
    }
    @Suppress("CyclomaticComplexMethod")
override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            1001 -> if (resultCode == RESULT_OK) doConnect() else { LogStore.add("用户未授权 VPN"); toast("需要授权 VPN 权限才能连接") }
            1002 -> { // 二维码图片
                val uri = data?.data ?: return
                thread {
                    val text = runCatching {
                        // 先读尺寸再采样解码，大图不全量进内存防OOM
                        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                        contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
                        var sample = 1
                        while (maxOf(bounds.outWidth, bounds.outHeight) / sample > 1600) sample *= 2
                        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
                        val bmp = contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
                            ?: return@runCatching null
                        val pixels = IntArray(bmp.width * bmp.height)
                        bmp.getPixels(pixels, 0, bmp.width, 0, 0, bmp.width, bmp.height)
                        val source = RGBLuminanceSource(bmp.width, bmp.height, pixels)
                        val decoded = MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(source))).text
                        bmp.recycle()
                        decoded
                    }.getOrNull()
                    val parsed = if (text.isNullOrBlank()) null
                        else ConfigParser.parseAll(text)
                    runOnUiThread {
                        if (text.isNullOrBlank() || parsed == null)
                            toast("没识别到二维码，换一张清晰的图试试")
                        else if (parsed.first.isEmpty()) toast("二维码里不是节点配置/链接")
                        else importWithConfirm(text, parsed.first, parsed.second, "扫码导入")
                    }
                }
            }
        }
    }
    private fun stopAllCores() {
        // 后台时 startService 会被系统拒绝导致停不掉：停止指令也走前台服务通道，
        // SingBoxService 收到 ACTION_STOP 会先前台化再停
        val stopIntent = Intent(this, SingBoxService::class.java)
            .setAction(SingBoxService.ACTION_STOP)
        runCatching {
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(stopIntent)
            else startService(stopIntent)
        }.onFailure {
            LogStore.add("前台通道停止失败，改 stopService 兜底：${it.message}")
            runCatching { stopService(stopIntent) }
                .onFailure { e -> LogStore.add("stopService 兜底也失败：${e.message}") }
        }
        synchronized(wgLock) {
            wgUpAllowedAttempt = -1
            runCatching { backend.setState(tunnel, Tunnel.State.DOWN, null) }
                .onFailure { LogStore.add("停止WireGuard失败：${it.message}") }
        }
    }
    /** 停止后回读真实状态确认，不无条件报已断开 */
    private fun waitStopped(timeoutMs: Long = 6000): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val wgUp = runCatching { backend.getState(tunnel) == Tunnel.State.UP }.getOrDefault(false)
            val st = CoreState.read(this)
            // starting/stopping 不算已停；running 心跳新鲜算活
            val coreBusy = st != null && (st.isAlive() ||
                (st.isStarting && System.currentTimeMillis() - st.ts < STARTING_FRESH_MS) ||
                st.step == "stopping")
            if (!wgUp && !coreBusy) return true
            Thread.sleep(200)
        }
        return false
    }
    /**
     * 故障转移统一入口：先停旧核心并 waitStopped 确认，再连下一个；
     * 旧隧道未确认停止时绝不叠加新连接（双 TUN/状态串台），清 connected 并恢复对账。
     * 调用前 connecting 已置 false；本函数在后台线程等待、回主线程决策。
     */
    private fun failoverOrStop(node: NodeConfig, tried: Set<String>, myAttempt: Int,
                               reason: String) {
        val failover = prefs.getBoolean("failover", false) ||
            currentGroup().type in listOf(GroupType.FALLBACK, GroupType.SMART)
        val next = if (failover) effectiveNode(tried + node.id) else null
        disconnecting = true
        thread {
            stopAllCores()
            val stopped = waitStopped()
            runOnUiThread {
                // 先验 attempt 再清 disconnecting（审查#2）：过期回调不能清掉
                // 更新操作正在用的 disconnecting 标记
                if (myAttempt != attemptId || manualDisconnect) { render(); return@runOnUiThread }
                disconnecting = false
                if (!stopped) {
                    connected = false; connectedNodeId = null
                    disconnectUnconfirmed = true
                    LogStore.add("故障转移中止：旧隧道未确认停止（$reason），已恢复状态对账")
                    toast("旧隧道未确认停止，已暂停自动切换，请看日志")
                    syncExternalState(); render()
                    return@runOnUiThread
                }
                if (next != null) {
                    toast("${node.name} $reason，自动切换到 ${next.name}")
                    LogStore.add("故障转移：${node.name} → ${next.name}（$reason）")
                    doConnect(next, tried + node.id)
                } else {
                    connected = false; connectedNodeId = null
                    toast("连接失败：${node.name} $reason（日志可导出）")
                    syncExternalState(); render()
                }
            }
        }
    }
    private fun disconnect() {
        if (disconnecting) { manualDisconnect = true; return }
        manualDisconnect = true
        flushTraffic()
        val myAttempt = ++attemptId // 作废进行中的连接轮询/线程结果
        mixedPassword = "" // 本会话 mixed 凭据作废
        val name = nodes.firstOrNull { it.id == connectedNodeId }?.name ?: selected()?.name ?: ""
        connecting = false; disconnecting = true; render()
        thread {
            stopAllCores()
            val stopped = waitStopped()
            runOnUiThread {
                if (myAttempt != attemptId) return@runOnUiThread // 过期回调不改新状态
                disconnecting = false
                // 断开未确认也清 connected/connectedNodeId，并恢复 ticker 对账：
                // 真实状态若仍运行，对账会恢复已连接显示供再次断开，不假装成功
                connected = false; connectedNodeId = null
                if (stopped) {
                    disconnectUnconfirmed = false
                    CoreState.write(this, false)
                    addHistory("断开 $name")
                    LogStore.add("已断开")
                } else {
                    disconnectUnconfirmed = true
                    LogStore.add("断开未确认：隧道可能仍在运行，已恢复状态对账")
                    toast("断开未确认，隧道可能仍在运行，正在对账")
                }
                syncExternalState(); render()
            }
        }
    }
    private fun reconnect(target: NodeConfig? = null) {
        if (disconnecting) return
        manualDisconnect = true
        val myAttempt = ++attemptId
        mixedPassword = ""
        connecting = false; disconnecting = true
        thread {
            stopAllCores()
            val stopped = waitStopped()
            runOnUiThread {
                if (myAttempt != attemptId) return@runOnUiThread // 过期回调不改新状态
                disconnecting = false
                connected = false; connectedNodeId = null
                if (!stopped) {
                    // 旧隧道未停就叠新连接会双 TUN 串台：中止重连，恢复对账
                    disconnectUnconfirmed = true
                    LogStore.add("重连中止：旧隧道未确认停止，已恢复状态对账")
                    toast("旧隧道未确认停止，已暂停重连，请看日志")
                    syncExternalState(); render()
                    return@runOnUiThread
                }
                disconnectUnconfirmed = false
                CoreState.write(this, false)
                doConnect(target)
            }
        }
    }
    /** 热切换：连接中点新节点自动断开重连，无需手动断开（Surge/小火箭行为） */
    private fun switchTo(n: NodeConfig) {
        if (disconnecting) { toast("正在切换/断开，稍后再点"); return }
        if ((connected || connecting) && n.id == connectedNodeId) { toast("已连接 ${n.name}"); return }
        selectedId = n.id; saveNodes()
        prefs.edit().putString("selectedGroup", "单独选节点").apply()
        if (connected || connecting) {
            toast("正在切换到 ${n.name}…")
            LogStore.add("热切换到 ${n.name}")
            flushTraffic(); reconnect(n)
        } else render()
    }
    @Suppress("LongMethod", "CyclomaticComplexMethod", "ReturnCount")
private fun doConnect(attemptNode: NodeConfig? = null,
                          tried: Set<String> = emptySet(), auto: Boolean = false) {
        if (disconnecting) { toast("正在断开，稍后再连接"); return }
        if (mode() == ProxyMode.DIRECT) { toast("直连模式不走代理"); return }
        if (prefs.getString("perAppMode", "exclude") == "include" &&
            (prefs.getStringSet("includedApps", emptySet()) ?: emptySet()).isEmpty()) {
            toast("分应用是「只走VPN」模式但还没选应用，先去设置里选")
            return
        }
        if (VpnService.prepare(this) != null) {
            LogStore.add("VPN授权未授予，无法连接")
            if (auto) {
                // 自动重连不自动弹授权框（后台弹窗会被系统拦/打扰）
                toast("VPN授权已失效，请打开清风手动连接")
            } else {
                toast("需要先授权 VPN 权限")
                startActivityForResult(VpnService.prepare(this), 1001)
            }
            return
        }
        manualDisconnect = false
        val myAttempt = ++attemptId
        val node = attemptNode ?: effectiveNode(tried) ?: run { toast("先导入节点"); tab = 3; buildRoot(); return }
        if (attemptNode == null && currentGroup().type == GroupType.LOAD_BALANCE)
            prefs.edit().putInt("rrCounter", prefs.getInt("rrCounter", 0) + 1).apply()
        if (node.protocol != "wireguard") { doConnectSingBox(node, tried, myAttempt); return }
        connecting = true; render()
        thread {
            try {
                // 自定义直连域名：连接前解析成IP排除（域名规则的真生效方案）
                val directIps = mutableListOf<String>()
                if (mode() == ProxyMode.RULE) {
                    customRules().filter { it.action == RuleAction.DIRECT && it.type != RuleType.IP_CIDR }.forEach { r ->
                        if (myAttempt != attemptId) return@thread
                        runCatching { InetAddress.getAllByName(r.value.removePrefix("*.")).forEach { a -> a.hostAddress?.let { if (RuleEngine.ipToLong(it) != null) directIps.add(it) } } }
                    }
                }
                val text = RuleEngine.applyToConfig(
                    node.configText, mode(),
                    lanBypass = prefs.getBoolean("lanBypass", true),
                    ipv6 = prefs.getBoolean("ipv6", false),
                    dns = dnsValue(),
                    excludedApps = prefs.getStringSet("excludedApps", emptySet()) ?: emptySet(),
                    directIps = directIps,
                    includedApps = if (prefs.getString("perAppMode", "exclude") == "include")
                        prefs.getStringSet("includedApps", emptySet()) ?: emptySet()
                    else emptySet()
                )
                val config = Config.parse(BufferedReader(StringReader(text)))
                // 握手新鲜度基准：上一轮连接的旧握手时间不能冒充本轮握手
                val prevHandshake = runCatching {
                    val st = backend.getStatistics(tunnel)
                    st.peers().maxOfOrNull { p -> st.peer(p)?.latestHandshakeEpochMillis() ?: 0L } ?: 0L
                }.getOrDefault(0L)
                val connectStart = System.currentTimeMillis()
                // attemptId 把关与 UP 原子化：取消已发生则绝不拉起隧道；
                // 取消在 UP 之后发生则由 disconnect 的 stopAllCores 关掉（同锁串行）
                val state: Tunnel.State
                synchronized(wgLock) {
                    if (myAttempt != attemptId || manualDisconnect) {
                        LogStore.add("WireGuard连接已取消（拉起前）")
                        runOnUiThread { if (myAttempt == attemptId) { connecting = false; render() } }
                        return@thread
                    }
                    wgUpAllowedAttempt = myAttempt
                    state = backend.setState(tunnel, Tunnel.State.UP, config)
                }
                // 验证握手：接口UP不等于对端可达，密钥错/UDP被封时也UP；
                // 握手时间必须晚于上一轮且不早于本轮开始（容 2 秒时钟偏差）
                var handshake = false
                if (state == Tunnel.State.UP) {
                    val deadline = System.currentTimeMillis() + 6000
                    while (System.currentTimeMillis() < deadline) {
                        if (myAttempt != attemptId || manualDisconnect) break
                        val hs = runCatching {
                            val st = backend.getStatistics(tunnel)
                            st.peers().any { p ->
                                val t = st.peer(p)?.latestHandshakeEpochMillis() ?: 0L
                                t > prevHandshake && t >= connectStart - 2000
                            }
                        }.getOrDefault(false)
                        if (hs) { handshake = true; break }
                        Thread.sleep(400)
                    }
                }
                runOnUiThread {
                    if (myAttempt != attemptId || manualDisconnect) return@runOnUiThread
                    connecting = false
                    when {
                        state == Tunnel.State.UP && handshake -> {
                            connected = true
                            reconnectAttempts = 0; probeFailCount = 0
                            lastProbeAt = System.currentTimeMillis()
                            node.latencyMs = (System.currentTimeMillis() - connectStart)
                                .coerceAtLeast(1)
                            node.latencyAt = System.currentTimeMillis()
                            since = System.currentTimeMillis(); rx = 0; tx = 0; lastRx = 0; lastTx = 0
                            rateSamples.clear(); peakDown = 0; peakUp = 0
                            selectedId = node.id; connectedNodeId = node.id; saveNodes()
                            prefs.edit().putLong("connectSince", since).apply()
                            addHistory("连接 ${node.name}（${currentGroup().name}·${mode().label}）")
                            LogStore.add("已连接 ${node.name}（${mode().label}，握手成功）")
                            syncExternalState(); render()
                        }
                        state == Tunnel.State.UP && !handshake -> {
                            // 未握手不置 connected：停隧道并走故障转移/报失败
                            connected = false; connectedNodeId = null
                            LogStore.add("连接失败 ${node.name}：WireGuard 6秒未握手，节点可能不可达")
                            syncExternalState(); render()
                            failoverOrStop(node, tried, myAttempt, "未握手")
                        }
                        else -> {
                            connected = false; connectedNodeId = null
                            LogStore.add("连接失败 ${node.name}：隧道状态 $state")
                            syncExternalState(); render()
                            failoverOrStop(node, tried, myAttempt, "隧道未启动")
                        }
                    }
                }
            } catch (e: Exception) {
                if (myAttempt != attemptId || manualDisconnect) return@thread
                LogStore.add("连接失败 ${node.name}：${e.message}")
                runOnUiThread {
                    if (myAttempt != attemptId || manualDisconnect) return@runOnUiThread
                    connecting = false; connected = false; connectedNodeId = null
                    syncExternalState(); render()
                    failoverOrStop(node, tried, myAttempt, "连接失败：${e.message}")
                }
            }
        }
    }
    @Suppress("LongMethod", "CyclomaticComplexMethod", "ReturnCount")
    private fun doConnectSingBox(node: NodeConfig, tried: Set<String> = emptySet(), myAttempt: Int = attemptId) {
        // 早期失败也走故障转移：脏节点/不支持节点不能卡死整条转移链
        val pn = proxyNodeFromJson(node.configText) ?: run {
            connecting = false
            LogStore.add("连接失败 ${node.name}：节点数据损坏")
            failoverOrStop(node, tried, myAttempt, "节点数据损坏")
            return
        }
        if (!Build.SUPPORTED_ABIS.contains("arm64-v8a")) {
            connecting = false
            LogStore.add("连接失败 ${node.name}：非 arm64 设备无 libbox")
            failoverOrStop(node, tried, myAttempt, "非 arm64 设备核心不可用")
            return
        }
        pn.unsupportedReason()?.let { reason ->
            connecting = false
            LogStore.add("连接失败 ${node.name}：$reason")
            failoverOrStop(node, tried, myAttempt, reason)
            return
        }
        pn.warningReason()?.let { LogStore.add("提醒：${node.name} $it"); toast(it) }
        connecting = true; render()
        val groupOutbounds = customRules().map { it.group }.filter { it.isNotBlank() }.distinct()
            .mapNotNull { gname ->
                val g = allGroups().firstOrNull { it.name == gname } ?: return@mapNotNull null
                val gn = g.resolve(nodes, selectedId) ?: return@mapNotNull null
                if (gn.protocol == "wireguard") {
                    LogStore.add("规则指向组「$gname」解析为WireGuard节点，sing-box无法用作组出站，该规则按普通动作走")
                    return@mapNotNull null
                }
                proxyNodeFromJson(gn.configText)?.takeIf { it.unsupportedReason() == null }?.let { gname to it }
                    ?: run { LogStore.add("规则指向组「$gname」节点不可用，该规则按普通动作走"); null }
            }.toMap()
        // 规则组解析失败界面明示，不静默回退主节点装没事（审查P2#11）
        val missingGroups = customRules().map { it.group }.filter { it.isNotBlank() }
            .distinct().filter { it !in groupOutbounds }
        if (missingGroups.isNotEmpty())
            toast("规则指向的策略组不可用（${missingGroups.joinToString("、")}），相关规则按普通代理走")
        // 每会话随机 mixed 凭据（审查#1）+ 本次连接 session 标识（审查#2）
        mixedUser = "qf" + java.util.UUID.randomUUID().toString().take(8)
        mixedPassword = java.util.UUID.randomUUID().toString().replace("-", "")
        val clientSession = "a$myAttempt-" + java.util.UUID.randomUUID().toString().take(8)
        val config = runCatching {
            SingBoxConfig.build(pn, mode(), customRules(), dnsOptions(), groupOutbounds,
                ruleSetDir = java.io.File(filesDir, "rulesets").absolutePath,
                lanBypass = prefs.getBoolean("lanBypass", true),
                mixedUser = mixedUser, mixedPassword = mixedPassword,
                ipv6 = prefs.getBoolean("ipv6", false))
        }.getOrElse {
            connecting = false
            LogStore.add("连接失败 ${node.name}：配置生成失败 ${it.message}")
            failoverOrStop(node, tried, myAttempt, "配置错误：${it.message}")
            return
        }
        val intent = Intent(this, SingBoxService::class.java)
            .putExtra("config", config)
            .putExtra("clientSession", clientSession)
            // include 模式不带排除集：旧排除列表会把所选应用过滤掉
            .putStringArrayListExtra("excludedApps",
                ArrayList(if (prefs.getString("perAppMode", "exclude") == "include")
                    emptySet() else prefs.getStringSet("excludedApps", emptySet())
                    ?: emptySet()))
            .putStringArrayListExtra("includedApps",
                ArrayList(if (prefs.getString("perAppMode", "exclude") == "include")
                    prefs.getStringSet("includedApps", emptySet()) ?: emptySet()
                else emptySet()))
        val startTs = System.currentTimeMillis()
        CoreState.write(this, false, step = "starting", session = clientSession)
        LogStore.add("启动核心连接 ${node.name}（${node.protocol.uppercase()}·${mode().label}）")
        runCatching {
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(intent) else startService(intent)
        }.onFailure {
            connecting = false
            LogStore.add("启动核心服务失败：${it.message}")
            failoverOrStop(node, tried, myAttempt, "启动核心服务失败：${it.message}")
            return
        }
        // 轮询核心进程写的状态文件，最长等 45 秒（首次启动要解规则集/建 TUN；
        // v2.6 的 15 秒在真机上不够且无步骤信息，超时只报“未回报”无法定位）
        val deadline = startTs + 45000
        fun poll() {
            if (myAttempt != attemptId || manualDisconnect) return
            val st = CoreState.read(this)
            // 只认本 session 的状态（审查#2）：旧核心心跳 running 不能冒充
            val mine = st != null && st.ts >= startTs &&
                st.session?.endsWith(":$clientSession") == true
            when {
                mine && st!!.running -> {
                    // 核心启动≠节点可用：经本地SOCKS入口做真实出站探测
                    LogStore.add("核心已启动，正在验证节点出站（节点通≠TUN通，浏览为准）…")
                    thread {
                        val probeStart = System.currentTimeMillis()
                        val ok = probeProxy()
                        val probeMs = System.currentTimeMillis() - probeStart
                        runOnUiThread {
                            if (myAttempt != attemptId) return@runOnUiThread
                            connecting = false
                            if (ok) {
                                connected = true
                                reconnectAttempts = 0; probeFailCount = 0
                                lastProbeAt = System.currentTimeMillis()
                                // HY2/TUIC 等 UDP 节点 TCP 测不到延迟，
                                // 连接探测耗时回填参与优选
                                node.latencyMs = probeMs.coerceAtLeast(1)
                                node.latencyAt = System.currentTimeMillis()
                                since = System.currentTimeMillis(); rx = 0; tx = 0; lastRx = 0; lastTx = 0
                                rateSamples.clear(); peakDown = 0; peakUp = 0
                                prefs.edit().putLong("connectSince", since).apply()
                                selectedId = node.id; connectedNodeId = node.id; saveNodes()
                                addHistory("连接 ${node.name}（${node.protocol.uppercase()}·${mode().label}）")
                                LogStore.add("已连接 ${node.name}（${node.protocol.uppercase()}，出站探测通过）")
                                syncExternalState(); render()
                            } else {
                                // 等 waitStopped 确认旧核心停了再连下一个，不靠固定延时猜
                                LogStore.add("连接失败 ${node.name}：核心已启动但出站探测不通（节点认证/参数/服务器问题）")
                                connected = false; connectedNodeId = null
                                syncExternalState(); render()
                                failoverOrStop(node, tried, myAttempt, "出站不通")
                            }
                        }
                    }
                }
                mine && st!!.error != null -> {
                    connecting = false
                    LogStore.add("连接失败 ${node.name}：${st.error}")
                    connected = false; connectedNodeId = null
                    syncExternalState(); render()
                    failoverOrStop(node, tried, myAttempt, "连接失败：${st.error}")
                }
                System.currentTimeMillis() > deadline -> {
                    connecting = false
                    val lastStep = st?.step ?: "无步骤回报（核心进程可能已崩溃）"
                    LogStore.add("连接超时 ${node.name}：核心 45 秒未回报成功，最后步骤：$lastStep")
                    connected = false; connectedNodeId = null
                    syncExternalState(); render()
                    failoverOrStop(node, tried, myAttempt, "连接超时（停在：$lastStep）")
                }
                else -> handler.postDelayed({ poll() }, 300)
            }
        }
        handler.postDelayed({ poll() }, 300)
    }
    /** 经本地 SOCKS 入口（mixed-in，带本会话凭据）探测出站是否真通。
     *  generate_204 只认 204（审查P2#16）：3xx 可能是门户拦截假阳性。 */
    @Suppress("MagicNumber")
    private fun probeProxy(): Boolean {
        val httpsPort = 443; val httpPort = 80; val expectedCode = 204
        val targets = listOf(
            Triple("www.gstatic.com", httpsPort, true),
            Triple("cp.cloudflare.com", httpPort, false))
        for ((host, port, https) in targets) {
            val ok = runCatching {
                Socks5.connect("127.0.0.1", SingBoxConfig.MIXED_PORT,
                    mixedUser, mixedPassword, host, port, 6000).use { socket ->
                    val (code, _, _) = Socks5.httpGet(socket, host, port,
                        "/generate_204", https, 6000)
                    code == expectedCode
                }
            }.getOrDefault(false)
            if (ok) return true
        }
        return false
    }
    private fun dnsValue(): String? {
        val custom = (prefs.getString("dnsCustom", "") ?: "").trim()
        if (prefs.getString("dns", "system") == "custom" && custom.isNotBlank()) {
            // 旧版本/脏存储的自定义 DNS 在使用前再校验，非法不进配置
            if (DnsValidate.validatePlainDnsList(custom) == null) return custom
            LogStore.add("自定义 DNS 无效已忽略：$custom")
            return null
        }
        return when (prefs.getString("dns", "system")) {
        "cloudflare" -> "1.1.1.1, 1.0.0.1"
        "google" -> "8.8.8.8, 8.8.4.4"
        "ali" -> "223.5.5.5, 223.6.6.6"
        "dnspod" -> "119.29.29.29"
        else -> null
        }
    }
    private fun dnsOptions() = DnsOptions(
        plainDns = dnsValue(),
        doh = (prefs.getString("doh", "") ?: "").trim()
            .takeIf { DnsValidate.validateDoh(it) == null } ?: run {
                LogStore.add("DoH 设置无效已忽略"); "" },
        dot = (prefs.getString("dot", "") ?: "").trim()
            .takeIf { DnsValidate.validateDot(it) == null } ?: run {
                LogStore.add("DoT 设置无效已忽略"); "" },
        split = prefs.getBoolean("dnsSplit", true),
        hosts = hostMappings().toMap()
    )
    private fun syncExternalState() {
        prefs.edit().putBoolean("connectedFlag", connected)
            .putString("connectedProtocol",
                if (connected) nodes.firstOrNull { it.id == connectedNodeId }?.protocol else null)
            .putString("connectedNodeId", if (connected) connectedNodeId else null)
            .putString("connectedNode",
                if (connected) nodes.firstOrNull { it.id == connectedNodeId }?.name ?: "" else "").apply()
        runCatching {
            val mgr = AppWidgetManager.getInstance(this)
            val ids = mgr.getAppWidgetIds(ComponentName(this, QingFengWidget::class.java))
            if (ids.isNotEmpty()) QingFengWidget().onUpdate(this, mgr, ids)
        }
        updateNotification()
        if (Build.VERSION.SDK_INT >= 30) runCatching {
            android.service.quicksettings.TileService.requestListeningState(
                this, ComponentName(this, QsTileService::class.java))
        }
    }
    private fun updateNotification() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (!connected) { nm.cancel(42); return }
        if (Build.VERSION.SDK_INT >= 26)
            nm.createNotificationChannel(NotificationChannel("vpn", "VPN连接", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 201,
            Intent(this, MainActivity::class.java).setAction(ControlAuth.ACTION_OPEN)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getActivity(this, 202,
            Intent(this, MainActivity::class.java).setAction(ControlAuth.ACTION_DISCONNECT)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                .putExtra("disconnect", true)
                .putExtra(ControlAuth.EXTRA_TOKEN, ControlAuth.token(this)),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val n = android.app.Notification.Builder(this, "vpn")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("清风 VPN 已连接")
            .setContentText("${nodes.firstOrNull { it.id == connectedNodeId }?.name ?: ""} · ${mode().label}")
            .setContentIntent(open).setOngoing(true)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "断开", stop)
            .build()
        runCatching { nm.notify(42, n) }
    }

    // ---------- 节点 ----------
    @Suppress("CyclomaticComplexMethod", "NestedBlockDepth", "LongMethod")
    private fun subscriptionSection() {
        // 订阅分组：按订阅链接展开/收起，展开可测速排序
        val subGroups = mutableListOf<Pair<String, List<NodeConfig>>>()
        subUrls().forEachIndexed { i, url ->
            val sid = subSourceId(url)
            val members = nodes.filter { it.source == sid ||
                (i == 0 && (it.source == "subscription" ||
                    (it.source.isEmpty() && it.group == "订阅"))) }
            val host = runCatching { java.net.URI(url).host ?: url }.getOrDefault(url)
            subGroups.add("订阅${i + 1} · $host" to members)
        }
        val manualNodes = nodes.filter { n -> subGroups.none { g -> g.second.any { it.id == n.id } } }
        if (manualNodes.isNotEmpty()) subGroups.add("手动导入" to manualNodes)
        if (subGroups.isNotEmpty()) {
            content.addView(sectionTitle("订阅分组"))
            subGroups.forEach { (label, members) ->
                val expanded = label in expandedSubs
                val head = whiteCard()
                head.addView(tv((if (expanded) "▾ " else "▸ ") + label +
                    "（${members.size} 个节点）", 16f, ink, true))
                val subIdx = label.substringAfter("订阅").substringBefore(" ").toIntOrNull()
                if (subIdx != null && subIdx in 1..subUrls().size) {
                    val url = subUrls()[subIdx - 1]
                    val info = SubUserinfo.parse(
                        prefs.getString("subUserinfo_${subSourceId(url)}", null)
                            ?: if (subIdx == 1) prefs.getString("subUserinfo", null) else null)
                    head.addView(tv(info?.label() ?: "流量：未知（更新订阅后刷新）",
                        13f, if (info?.isLow() == true) red else sub, info?.isLow() == true))
                }
                head.setOnClickListener {
                    if (expanded) expandedSubs.remove(label) else expandedSubs.add(label)
                    render()
                }
                content.addView(head)
                if (expanded) {
                    val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
                    btnRow.addView(chip("测速本组") { batchLatency(members) })
                    btnRow.addView(chip("按延迟排序") {
                        val sorted = SpeedMath.sortByLatency(members)
                        val ids = members.map { it.id }.toSet()
                        nodes = (sorted + nodes.filter { it.id !in ids }).toMutableList()
                        saveNodes(); render(); toast("本组已按延迟排序")
                    })
                    btnRow.addView(chip("按速度排序") {
                        val sorted = members.sortedByDescending { it.speedMbps }
                        val ids = members.map { it.id }.toSet()
                        nodes = (sorted + nodes.filter { it.id !in ids }).toMutableList()
                        saveNodes(); render(); toast("本组已按速度排序")
                    })
                    content.addView(btnRow)
                    members.forEach { n ->
                        val row = whiteCard()
                        val stale = n.latencyMs >= 0 && SpeedMath.freshLatency(n) < 0
                        row.addView(tv((if (n.id == selected()?.id) "● " else "") + n.name +
                            "  " + when {
                                n.latencyMs >= 0 -> "${n.latencyMs} ms" + if (stale) " 过期" else ""
                                else -> "—"
                            } + if (n.speedMbps > 0) " · " + SpeedMath.fmtMbps(n.speedMbps) else "",
                            15f, if (stale) red else ink, true))
                        row.addView(tv(n.protocol.uppercase() + " · " + n.endpoint, 12f, sub))
                        row.setOnClickListener { switchTo(n) }
                        row.setOnLongClickListener { nodeMenu(n); true }
                        content.addView(row)
                    }
                    if (members.isEmpty()) content.addView(tv("该订阅暂无节点，点更新订阅拉取", 13f, sub))
                }
            }
        }

    }
    private fun nodesTab() {
        val hero = gradCard(1)
        hero.addView(rowOf(
            LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
                addView(tv("节点", 13f, blue, true))
                addView(tv("选一个节点开始", 24f, ink, true))
                addView(tv("延迟、速度和分组看得更清楚", 13f, sub))
            }.apply { layoutParams = LinearLayout.LayoutParams(0, -2, 1f) },
            iconBadge("globe", 1, 64)))
        val chips = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        chips.addView(chip("${nodes.size} 个节点"))
        chips.addView(chip(if (testing) "测速中…" else "批量测延迟") { batchLatency() })
        chips.addView(chip("选最快") { pickFastest() })
        hero.addView(chips)
        content.addView(hero)
        content.addView(sectionTitle("策略模式"))
        val modeRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        ProxyMode.values().forEach { m ->
            modeRow.addView(chip((if (mode() == m) "✓ " else "") + m.label, mode() == m) { setMode(m) })
        }
        content.addView(modeRow)
        content.addView(tv(mode().desc + " · 连接中切换自动重连生效", 12f, sub))
        content.addView(spacer(8))

        val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun act(label: String, fn: () -> Unit) = TextView(this).apply {
            text = label; gravity = Gravity.CENTER; textSize = 12.5f; setTextColor(ink); surgeFont(450, 12.5f)
            background = pressable(rounded(cardBg, 16, hairline), 16)
            setPadding(dp(6), dp(14), dp(6), dp(14))
            layoutParams = LinearLayout.LayoutParams(0, -2, 1f).apply { rightMargin = dp(8); bottomMargin = dp(12) }
            setOnClickListener { fn() }
        }
        actions.addView(act(if (speedTesting) "测速中…" else "下载测速") { downloadSpeed() })
        actions.addView(act("排序") {
            AlertDialog.Builder(this).setTitle("节点排序")
                .setItems(arrayOf("按延迟（低→高）", "按速度（高→低）", "按名称")) { _, w ->
                    nodes = when (w) {
                        0 -> SpeedMath.sortByLatency(nodes)
                        1 -> nodes.sortedByDescending { it.speedMbps }
                        else -> nodes.sortedBy { it.name }
                    }.toMutableList(); saveNodes(); render(); toast("已排序")
                }.show()
        })
        actions.addView(act("更新订阅") { updateSubscription(manual = true) })
        content.addView(actions)

        // 策略组
        content.addView(sectionTitle("节点选择方式"))
        val groupScroll = HorizontalScrollView(this).apply { isHorizontalScrollBarEnabled = false }
        val groupRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        allGroups().forEach { g ->
            val sel = currentGroup().name == g.name
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(18), dp(14), dp(18), dp(14))
                background = pressable(rounded(if (sel) selBg else cardBg, 20, if (sel) blue else hairline), 20)
                layoutParams = LinearLayout.LayoutParams(dp(168), -2).apply { rightMargin = dp(10); bottomMargin = dp(12) }
                setOnClickListener {
                    if (disconnecting) toast("正在切换，稍后再点")
                    else {
                        prefs.edit().putString("selectedGroup", g.name).apply()
                        toast("选择方式：${g.name}（${g.type.desc}）")
                        if (connected || connecting) { flushTraffic(); reconnect(effectiveNode()) } else render()
                    }
                }
                setOnLongClickListener { groupMenu(g); true }
            }
            card.addView(tv((if (sel) "✓ " else "") + g.name, 16f, ink, true))
            card.addView(tv(g.type.label, 12f, blue, true))
            val eff = g.resolve(nodes, selectedId, prefs.getInt("rrCounter", 0))
            card.addView(tv(eff?.let { "→ ${it.name}" } ?: "暂无成员", 12f, sub))
            groupRow.addView(card)
        }
        val addCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER
            setPadding(dp(18), dp(14), dp(18), dp(14))
            background = pressable(rounded(cardBg, 20, hairline), 20)
            layoutParams = LinearLayout.LayoutParams(dp(120), -2).apply { bottomMargin = dp(12) }
            setOnClickListener { addGroupDialog() }
        }
        addCard.addView(tv("＋ 新建组", 16f, blue, true))
        groupRow.addView(addCard)
        groupScroll.addView(groupRow)
        content.addView(groupScroll)
        content.addView(tv("长按策略组：测成员延迟 / 删除（内置组不可删）", 11f, faint))

        subscriptionSection()
        // 分组筛选
        val groups = listOf("全部", "★ 收藏") + nodes.map { it.group }.distinct()
        if (groups.size > 2) {
            val gr = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            val scroll = HorizontalScrollView(this).apply { isHorizontalScrollBarEnabled = false; addView(gr) }
            groups.forEach { g -> gr.addView(chip(g, groupFilter == g) { groupFilter = g; render() }) }
            content.addView(scroll); content.addView(spacer(10))
        }

        val shown = nodes.filter { when (groupFilter) { "全部" -> true; "★ 收藏" -> it.favorite; else -> it.group == groupFilter } }
        if (shown.isEmpty()) {
            content.addView(emptyCard("还没有节点", "点这里去「导入」粘贴配置、填订阅链接，或选二维码图片导入。") { tab = 3; buildRoot() })
        }
        shown.forEachIndexed { idx, n ->
            val sel = n.id == selected()?.id
            val c = gradCard(idx)
            c.orientation = LinearLayout.HORIZONTAL; c.gravity = Gravity.CENTER_VERTICAL
            c.addView(iconBadge(if (n.favorite) "star" else "globe", idx, 52))
            val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            col.addView(tv((if (sel) "● " else "") + n.name, 17f, if (sel) blue else ink, true))
            col.addView(tv(n.endpoint + if (n.remark.isNotEmpty()) " · ${n.remark}" else "", 13f, sub))
            val tagRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            tagRow.addView(chip(if (n.protocol == "wireguard") "WireGuard" else n.protocol.uppercase())); tagRow.addView(chip(n.group))
            if (n.speedMbps > 0) tagRow.addView(chip(SpeedMath.fmtMbps(n.speedMbps)))
            col.addView(tagRow)
            c.addView(col, LinearLayout.LayoutParams(0, -2, 1f))
            val stale = n.latencyMs >= 0 && SpeedMath.freshLatency(n) < 0
            val latColor = when {
                stale -> red; n.latencyMs in 0..119 -> green
                n.latencyMs in 120..300 -> amber; n.latencyMs > 300 -> red
                else -> faint }
            c.addView(tv(when {
                n.latencyMs >= 0 -> "${n.latencyMs} ms" + if (stale) " 过期" else ""
                n.protocol in listOf("wireguard", "hysteria2", "tuic") -> "UDP"
                else -> "—"
            }, 15f, latColor, true))
            c.addView(IconView("chevR", faint, 18).apply { layoutParams = LinearLayout.LayoutParams(-2, -2).apply { leftMargin = dp(6) } })
            c.setOnClickListener { switchTo(n) }
            c.setOnLongClickListener { nodeMenu(n); true }
            content.addView(c)
        }
        content.addView(tv("长按节点：收藏 / 备注 / 分组 / 单独测延迟 / 删除", 11f, faint).apply { gravity = Gravity.CENTER })
    }

    private fun groupMenu(g: PolicyGroup) {
        val items = if (g.builtin) arrayOf("测成员延迟") else arrayOf("测成员延迟", "删除策略组")
        AlertDialog.Builder(this).setTitle("${g.name}（${g.type.label}）").setItems(items) { _, which ->
            when (which) {
                0 -> {
                    val members = g.members(nodes)
                    if (members.isEmpty()) toast("组里暂无节点")
                    else {
                        toast("正在测 ${members.size} 个成员延迟…")
                        val pool = Executors.newFixedThreadPool(8)
                        val latch = java.util.concurrent.CountDownLatch(members.size)
                        members.forEach { n -> pool.execute {
                            try { n.latencyMs = pingNode(n) }
                            catch (t: Throwable) { n.latencyMs = -1 }
                            n.latencyAt = System.currentTimeMillis()
                            latch.countDown() } }
                        thread { latch.await(); pool.shutdown(); saveNodes()
                            runOnUiThread { LogStore.add("策略组 ${g.name} 测速完成"); render() } }
                    }
                }
                1 -> {
                    if (connected || connecting) {
                        toast("已连接/连接中不能删策略组，先断开"); return@setItems
                    }
                    val gs = customGroups(); gs.removeAll { it.name == g.name }; saveGroups(gs)
                    if (prefs.getString("selectedGroup", "") == g.name)
                        prefs.edit().putString("selectedGroup", "手动选择").apply()
                    toast("已删除策略组 ${g.name}"); render()
                }
            }
        }.show()
    }
    private fun addGroupDialog() {
        if (nodes.isEmpty()) { toast("先导入节点再建组"); return }
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(10), dp(20), 0) }
        val nameInput = EditText(this).apply { hint = "组名，如 日本优选"; textSize = 14f; surgeFont(400, 14f) }
        val typeSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item,
                GroupType.values().map { "${it.label}（${it.desc}）" }) }
        layout.addView(tv("组名", 13f, sub)); layout.addView(nameInput)
        layout.addView(tv("类型", 13f, sub)); layout.addView(typeSpinner)
        AlertDialog.Builder(this).setTitle("新建策略组").setView(layout)
            .setPositiveButton("下一步选成员") { _, _ ->
                val name = nameInput.text.toString().trim()
                if (name.isEmpty() || name.contains("|") || name.contains(",")) { toast("组名不能为空且不能含 | 或逗号"); return@setPositiveButton }
                if (allGroups().any { it.name == name }) { toast("已有同名策略组"); return@setPositiveButton }
                val type = GroupType.values()[typeSpinner.selectedItemPosition]
                val nameCounts = nodes.groupingBy { it.name }.eachCount()
                val names = nodes.map {
                    if ((nameCounts[it.name] ?: 0) > 1) "${it.name}（${it.endpoint}）"
                    else it.name
                }.toTypedArray()
                val checked = BooleanArray(nodes.size) { true }
                AlertDialog.Builder(this).setTitle("选择成员（$name）")
                    .setMultiChoiceItems(names, checked) { _, i, c -> checked[i] = c }
                    .setPositiveButton("创建") { _, _ ->
                        val members = nodes.filterIndexed { i, _ -> checked[i] }
                            .map {
                                if ((nameCounts[it.name] ?: 0) > 1)
                                    "${it.name}@${it.endpoint}" else it.name
                            }
                        if (members.isEmpty()) { toast("至少选一个成员"); return@setPositiveButton }
                        val gs = customGroups(); gs.add(PolicyGroup(name, type, members)); saveGroups(gs)
                        prefs.edit().putString("selectedGroup", name).apply()
                        LogStore.add("新建策略组 $name"); toast("策略组 $name 已创建"); render()
                    }.setNegativeButton("取消", null).show()
            }.setNegativeButton("取消", null).show()
    }
    @Suppress("CyclomaticComplexMethod")
private fun nodeMenu(n: NodeConfig) {
        val items = arrayOf(
            if (n.favorite) "取消收藏" else "收藏节点", "编辑备注", "设置分组", "单独测延迟", "删除节点")
        AlertDialog.Builder(this).setTitle(n.name).setItems(items) { _, which ->
            when (which) {
                0 -> { n.favorite = !n.favorite; saveNodes(); render() }
                1 -> textDialog("节点备注", n.remark) { n.remark = it; saveNodes(); render() }
                2 -> textDialog("节点分组", n.group) { if (it.isNotBlank()) { n.group = it; saveNodes(); render() } }
                3 -> thread {
                    n.latencyMs = pingNode(n); n.latencyAt = System.currentTimeMillis()
                    saveNodes()
                    runOnUiThread {
                        if (n.protocol in listOf("wireguard", "hysteria2", "tuic"))
                            toast("UDP 协议测不了 TCP 延迟，连接成功后自动回填")
                        render()
                    }
                }
                4 -> when {
                    connected || connecting -> toast("已连接/连接中不能删除节点，先断开")
                    testing || speedTesting -> toast("测速中不能删除，测完再删")
                    else -> { nodes.remove(n); if (selectedId == n.id) selectedId = nodes.firstOrNull()?.id; saveNodes(); LogStore.add("删除节点 ${n.name}"); render() } }
            }
        }.show()
    }
    private fun textDialog(title: String, initial: String, onOk: (String) -> Unit) {
        val et = EditText(this).apply { setText(initial); setSelection(text.length); textSize = 14f; surgeFont(400, 14f) }
        AlertDialog.Builder(this).setTitle(title).setView(et)
            .setPositiveButton("确定") { _, _ -> onOk(et.text.toString().trim()) }
            .setNegativeButton("取消", null).show()
    }

    private fun pingNode(n: NodeConfig): Long =
        // UDP 协议 TCP connect 测不准/永远超时，明确跳过靠连接回填
        if (n.protocol in listOf("wireguard", "hysteria2", "tuic")) -1
        else ping(n.endpoint)

    private fun ping(endpoint: String): Long {
        val hp = ConfigParser.endpointHostPort(endpoint) ?: return -1
        val start = System.currentTimeMillis()
        return try {
            Socket().use { it.connect(InetSocketAddress(hp.first, hp.second), 2500) }
            System.currentTimeMillis() - start
        } catch (e: Exception) { -1 }
    }
    private fun batchLatency(target: List<NodeConfig>? = null) {
        if (nodes.isEmpty()) { toast("还没有节点，先去「导入」添加"); return }
        if (testing) { toast("正在测延迟，测完再点"); return }
        testing = true; render(); toast("正在批量测延迟…（TCP连通延迟）")
        val snapshot = (target ?: nodes).toList()
        val pool = Executors.newFixedThreadPool(8)
        val latch = java.util.concurrent.CountDownLatch(snapshot.size)
        val results = java.util.concurrent.ConcurrentHashMap<String, Long>()
        snapshot.forEach { n -> pool.execute {
            val ms = try { pingNode(n) } catch (t: Throwable) { -1L }
            results[n.id] = ms
            latch.countDown() } }
        thread {
            latch.await(); pool.shutdown()
            // 只回填仍存在的节点（测速期间被删/订阅替换的不复活）
            synchronized(nodesLock) {
                nodes.forEach { n -> results[n.id]?.let {
                    n.latencyMs = it; n.latencyAt = System.currentTimeMillis() } }
            }
            saveNodes()
            runOnUiThread { testing = false; LogStore.add("批量测延迟完成"); render() }
        }
    }
    private fun pickFastest() {
        if (testing) { toast("测速中，测完再选最快"); return }
        val usable = nodes.filter { n -> n.protocol == "wireguard" ||
            proxyNodeFromJson(n.configText)?.unsupportedReason() == null }
        val best = SpeedMath.fastest(usable)
        if (best == null) {
            toast("没有新鲜延迟数据：先批量测延迟（UDP节点连接成功后回填，过期需重测）")
            return
        }
        toast("已选最快：${best.name}（${best.latencyMs}ms）")
        switchTo(best)
    }
    @Suppress("MagicNumber", "CyclomaticComplexMethod", "LongMethod")
    private fun downloadSpeed() {
        if (speedTesting) { toast("正在下载测速，测完再点"); return }
        if (!connected) { toast("下载测速测的是当前连接：先连接节点再测"); return }
        speedTesting = true; toast("正在下载测速（约10MB，经代理）…"); render()
        val speedNodeId = connectedNodeId
        val isSingBox = nodes.firstOrNull { it.id == speedNodeId }?.protocol != "wireguard"
        thread {
            var speedError: String? = null
            // 总时长上限 30 秒（审查#13）：慢速节点不能无限挂测速线程
            val httpsPort = 443
            val speedLimitMs = 30_000L
            val speedByteCap = 12_000_000L
            val deadline = System.currentTimeMillis() + speedLimitMs
            fun checkAlive(): Boolean {
                val alive = when {
                    !connected || connectedNodeId != speedNodeId -> {
                        speedError = "测速中连接已断开/切换，结果作废"; false }
                    System.currentTimeMillis() > deadline -> {
                        speedError = "测速超时（30秒上限），结果作废"; false }
                    else -> true
                }
                return alive
            }
            val result = runCatching {
                if (isSingBox) {
                    // 经带凭据的本地 SOCKS 入口测（App被排除在TUN外，直连是假测速）
                    if (CoreState.read(this)?.isAlive() != true) {
                        speedError = "sing-box 核心未运行，无法测速（不直连测）"
                        return@runCatching 0.0
                    }
                    Socks5.connect("127.0.0.1", SingBoxConfig.MIXED_PORT,
                        mixedUser, mixedPassword, "speed.cloudflare.com", httpsPort, 8000)
                        .use { socket ->
                            val (code, ins, headers) = Socks5.httpGet(socket,
                                "speed.cloudflare.com", httpsPort,
                                "/__down?bytes=10000000", https = true, 8000)
                            if (code !in 200..299) return@use 0.0
                            val start = System.currentTimeMillis(); var total = 0L
                            val buf = ByteArray(65536)
                            val chunked = headers["transfer-encoding"]
                                ?.contains("chunked") == true
                            if (chunked) {
                                val reader = java.io.BufferedInputStream(ins)
                                while (true) {
                                    if (!checkAlive()) return@use 0.0
                                    var sizeLine = ""
                                    while (true) { val b = reader.read()
                                        if (b < 0 || b == '\n'.code) break
                                        if (b != '\r'.code) sizeLine += b.toChar() }
                                    val size = sizeLine.trim().substringBefore(";")
                                        .toIntOrNull(16) ?: break
                                    if (size == 0) break
                                    var remain = size
                                    while (remain > 0) {
                                        val r = reader.read(buf, 0, minOf(buf.size, remain))
                                        if (r < 0) break
                                        total += r; remain -= r
                                        if (total > speedByteCap) break
                                    }
                                    if (total > speedByteCap) break
                                    reader.read(); reader.read() // CRLF
                                }
                            } else {
                                while (true) {
                                    if (!checkAlive()) return@use 0.0
                                    socket.soTimeout = maxOf(1000,
                                        (deadline - System.currentTimeMillis()).toInt())
                                    val r = ins.read(buf); if (r < 0) break; total += r
                                    if (total > speedByteCap) break
                                }
                            }
                            if (total < 1_000_000) 0.0
                            else SpeedMath.mbps(total, System.currentTimeMillis() - start)
                        }
                } else {
                    // WireGuard 绑 VPN 网络测，找不到直接报错，绝不直连兜底
                    val cm = getSystemService(ConnectivityManager::class.java)
                    val vpnNet = cm?.allNetworks?.firstOrNull { net ->
                        cm.getNetworkCapabilities(net)
                            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
                    if (vpnNet == null ||
                        runCatching { backend.getState(tunnel) == Tunnel.State.UP }
                            .getOrDefault(false) != true) {
                        speedError = "未找到 WireGuard VPN 网络，无法测速（不直连测）"
                        return@runCatching 0.0
                    }
                    val url = URL("https://speed.cloudflare.com/__down?bytes=10000000")
                    val conn = vpnNet.openConnection(url) as HttpURLConnection
                    try {
                        conn.connectTimeout = 8000; conn.readTimeout = 10000
                        conn.setRequestProperty("User-Agent", AppVersion.UA)
                    if (conn.responseCode !in 200..299) return@runCatching 0.0
                        val start = System.currentTimeMillis(); var total = 0L
                        conn.inputStream.use { ins ->
                            val buf = ByteArray(65536)
                            while (true) {
                                if (!checkAlive()) return@runCatching 0.0
                                val r = ins.read(buf); if (r < 0) break; total += r
                                if (total > speedByteCap) break
                            }
                        }
                        if (total < 1_000_000) 0.0
                        else SpeedMath.mbps(total, System.currentTimeMillis() - start)
                    } finally { conn.disconnect() } // 审查#13：异常路径也关连接
                }
            }.getOrDefault(0.0)
            runOnUiThread {
                speedTesting = false
                if (result > 0 && connected && connectedNodeId == speedNodeId) {
                    nodes.firstOrNull { it.id == speedNodeId }?.let { it.speedMbps = result; saveNodes() }
                    LogStore.add("下载测速：${SpeedMath.fmtMbps(result)}")
                    toast("下载速度 ${SpeedMath.fmtMbps(result)}")
                } else {
                    val msg = speedError ?: "测速失败，检查连接后重试"
                    LogStore.add("下载测速失败：$msg")
                    toast(msg)
                }
                render()
            }
        }
    }

    // ---------- 配置：出站模式 + DNS（Surge式） ----------
    private fun outboundCard() {
        val c = whiteCard()
        c.addView(tv("出站模式", 17f, blue, true))
        c.addView(spacer(8))
        listOf(ProxyMode.RULE to "智能分流", ProxyMode.GLOBAL to "全局代理", ProxyMode.DIRECT to "全部直连").forEach { (m, label) ->
            val sel = mode() == m
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(16), dp(14), dp(16), dp(14))
                background = pressable(rounded(if (sel) selBg else Color.TRANSPARENT, 16), 16)
                layoutParams = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(6) }
                setOnClickListener { if (sel) toast("当前就是${label}") else setMode(m) }
            }
            if (sel) row.addView(IconView("check", blue, 20).apply {
                layoutParams = LinearLayout.LayoutParams(dp(36), dp(24)) })
            else row.addView(Space(this).apply { layoutParams = LinearLayout.LayoutParams(dp(36), dp(24)) })
            val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            col.addView(tv(label, 17f, ink, true))
            if (sel) col.addView(tv(when (m) {
                ProxyMode.RULE -> "国内直连，油管/X/Telegram等国外走代理。"
                ProxyMode.GLOBAL -> "全部流量走代理。"
                ProxyMode.DIRECT -> "不走代理，直接上网。"
            }, 13f, sub))
            row.addView(col, LinearLayout.LayoutParams(0, -2, 1f))
            c.addView(row)
        }
        val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.END }
        btnRow.addView(chip("代理") { tab = 2; buildRoot() })
        btnRow.addView(chip("规则") { scrollView?.post { scrollView?.smoothScrollTo(0, content.height) } })
        c.addView(btnRow)
        content.addView(c)
    }
    private fun dnsCard() {
        val green = green
        val c = whiteCard()
        c.addView(tv("DNS", 17f, green, true))
        c.addView(tv("选择 DNS 服务器、添加加密 DNS，并在本地映射主机名。", 13f, sub))
        c.addView(spacer(6))
        c.addView(tv("当前：${dnsLabel()}", 14f, ink))
        val doh = prefs.getString("doh", "") ?: ""
        val dot = prefs.getString("dot", "") ?: ""
        if (doh.isNotBlank()) c.addView(tv("加密DNS DoH：$doh", 13f, sub))
        if (dot.isNotBlank()) c.addView(tv("加密DNS DoT：$dot", 13f, sub))
        val hosts = hostMappings()
        c.addView(tv("本地映射 ${hosts.size} 条 · 分流DNS ${if (prefs.getBoolean("dnsSplit", true)) "开" else "关"}", 13f, sub))
        c.addView(tv("引导解析：只解析节点域名与加密DNS主机名；国内DNS走加密DoH引导，" +
            "国外普通DNS为明文UDP引导（业务域名经代理加密查）。" +
            "DoH/DoT可填IP字面量如 https://1.1.1.1/dns-query、[2606:4700:4700::1111]:853。",
            12f, sub))
        val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.END }
        btnRow.addView(chip("DNS 服务器") { dnsDialog() })
        btnRow.addView(chip("本地 DNS 映射") { hostsDialog() })
        c.addView(btnRow)
        content.addView(c)
    }
    private fun hostMappings(): List<Pair<String, String>> =
        (prefs.getString("hosts", "") ?: "").lines().mapNotNull {
            val p = it.trim().split("=", limit = 2)
            if (p.size == 2 &&
                DnsValidate.validateHostsEntry(p[0].trim(), p[1].trim()) == null)
                p[0].trim().lowercase() to p[1].trim() else null
        }
    private fun hostsDialog() {
        val hosts = hostMappings().toMutableList()
        val items = (hosts.map { "${it.first} → ${it.second}（点按删除）" } +
            listOf("＋ 添加映射", "添加预置示例", "按域名排序")).toTypedArray()
        AlertDialog.Builder(this).setTitle("本地 DNS 映射（hosts）")
            .setItems(items) { _, which ->
                if (which == hosts.size + 1) {
                    val preset = listOf("*.weixin.com" to "119.29.29.29",
                        "*testflight.apple.com" to "8.8.4.4")
                    preset.forEach { pr -> if (hosts.none { it.first == pr.first }) hosts.add(pr) }
                    prefs.edit().putString("hosts",
                        hosts.joinToString("\n") { "${it.first}=${it.second}" }).apply()
                    toast("已添加预置示例"); render()
                } else if (which == hosts.size + 2) {
                    hosts.sortBy { it.first }
                    prefs.edit().putString("hosts",
                        hosts.joinToString("\n") { "${it.first}=${it.second}" }).apply()
                    toast("已按域名排序"); render()
                } else if (which == hosts.size) {
                    val et = EditText(this).apply { hint = "域名=IP，如 router.local=192.168.1.1"; textSize = 14f; surgeFont(400, 14f) }
                    AlertDialog.Builder(this).setTitle("添加映射").setView(et)
                        .setPositiveButton("添加") { _, _ ->
                            val parts = et.text.toString().trim().split("=", limit = 2)
                            val hostsErr = if (parts.size != 2) "格式不对：域名=IP，如 nas.local=192.168.1.10"
                                else DnsValidate.validateHostsEntry(parts[0].trim(), parts[1].trim())
                            if (hostsErr != null)
                                toast(hostsErr)
                            else {
                                hosts.removeAll { it.first == parts[0].trim().lowercase() }
                                hosts.add(parts[0].trim().lowercase() to parts[1].trim())
                                prefs.edit().putString("hosts", hosts.joinToString("\n") { "${it.first}=${it.second}" }).apply()
                                render(); if (connected) toast("映射已保存，重连后生效（sing-box）")
                            }
                        }.setNegativeButton("取消", null).show()
                } else {
                    val removed = hosts.removeAt(which)
                    prefs.edit().putString("hosts", hosts.joinToString("\n") { "${it.first}=${it.second}" }).apply()
                    toast("已删除映射 ${removed.first}"); render()
                }
            }
            .setMessage("sing-box核心真生效；WireGuard协议不支持hosts映射。")
            .setNegativeButton("关闭", null).show()
    }

    // ---------- 规则 ----------
    private fun rulesTab() {
        val hero = gradCard(2)
        hero.addView(rowOf(
            LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
                addView(tv("配置", 13f, blue, true))
                addView(tv("出站、DNS 与规则", 24f, ink, true))
                addView(tv("规则模式下生效；全局/直连模式不看规则", 13f, sub))
            }.apply { layoutParams = LinearLayout.LayoutParams(0, -2, 1f) },
            iconBadge("compass", 2, 64)))
        val chips = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        chips.addView(chip("当前：${mode().label}", true))
        chips.addView(chip("内置国内域名 ${RuleEngine.cnDomainSuffixes.size} 条"))
        chips.addView(chip("国内IP段 ${RuleEngine.cnCidrs.size} 条"))
        hero.addView(chips)
        content.addView(hero)
        outboundCard()
        dnsCard()

        // 规则测试
        val testCard = whiteCard()
        testCard.addView(tv("规则测试", 17f, ink, true))
        testCard.addView(tv("输入域名或IP，看它会走直连还是代理" +
            "（近似判定：内置精简国内集，非核心全量规则集，实际以连接后为准）", 13f, sub))
        testCard.addView(spacer(8))
        val testInput = input("例如 baidu.com / youtube.com / 8.8.8.8").apply { setText(draftRuleTest); watch { draftRuleTest = it } }
        testCard.addView(testInput)
        val testResult = tv("", 15f, blue, true)
        testCard.addView(pillButton("测试") {
            val t = testInput.text.toString().trim()
            if (t.isEmpty()) { toast("先输入域名或IP"); return@pillButton }
            val (action, why) = RuleEngine.decide(t, customRules())
            testResult.text = "$t → ${action.label}（近似：$why）"
        })
        testCard.addView(testResult)
        content.addView(testCard)

        // 自定义规则
        content.addView(sectionTitle("我的规则"))
        val rules = customRules()
        if (rules.isEmpty()) {
            content.addView(emptyCard("暂无自定义规则", "点这里添加：例如把公司域名设为直连，或把某个网站强制走代理。") { addRuleDialog() })
        }
        rules.forEachIndexed { i, r ->
            val c = whiteCard()
            c.orientation = LinearLayout.HORIZONTAL; c.gravity = Gravity.CENTER_VERTICAL
            c.addView(iconBadge(when (r.action) { RuleAction.DIRECT -> "arrowR"; RuleAction.PROXY -> "globe"; RuleAction.REJECT -> "ban" }, i, 46))
            val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            col.addView(tv(r.value, 16f, ink, true))
            col.addView(tv("${r.type.label} → ${if (r.group.isNotBlank()) "策略组「${r.group}」" else r.action.label}", 13f, sub))
            c.addView(col, LinearLayout.LayoutParams(0, -2, 1f))
            c.addView(FrameLayout(this).apply {
                background = pressable(rounded(Color.TRANSPARENT, 999), 999)
                layoutParams = LinearLayout.LayoutParams(dp(44), dp(44))
                addView(IconView("trash", faint, 20), FrameLayout.LayoutParams(-2, -2, Gravity.CENTER))
                contentDescription = "删除规则"
                setOnClickListener {
                    AlertDialog.Builder(this@MainActivity).setTitle("删除规则？")
                        .setMessage("${r.value} → ${r.action.label}${if (r.group.isNotBlank()) "（组：${r.group}）" else ""}")
                        .setPositiveButton("删除") { _, _ ->
                            val rs = customRules(); if (i in rs.indices) rs.removeAt(i)
                            saveRules(rs); LogStore.add("删除规则 ${r.value}"); render() }
                        .setNegativeButton("取消", null).show()
                } })
            content.addView(c)
        }
        content.addView(pillButton("添加规则") { addRuleDialog() })
        val note = whiteCard()
        note.addView(tv("规则怎么生效（说实话）", 15f, ink, true))
        note.addView(tv("• sing-box节点：自定义直连/强制代理/拒绝/指向策略组都真生效（规则模式）。\n• WireGuard节点：只支持直连域名解析成IP排除，强制代理/拒绝/组规则不生效。\n• 国内域名/IP：sing-box用内置规则集直连；WireGuard用内置IP段排除。", 13f, sub))
        content.addView(note)
    }
    private fun addRuleDialog() {
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(10), dp(20), 0) }
        val typeSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, RuleType.values().map { it.label })
        }
        val valueInput = EditText(this).apply { hint = "域名后缀如 example.com / 关键词 / IP段如 1.2.3.0/24"; textSize = 14f; surgeFont(400, 14f) }
        val actionSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, RuleAction.values().map { it.label })
        }
        val groupNames = listOf("不指向策略组") + allGroups().map { it.name }
        val groupSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, groupNames) }
        layout.addView(tv("规则类型", 13f, sub)); layout.addView(typeSpinner)
        layout.addView(tv("匹配内容", 13f, sub)); layout.addView(valueInput)
        layout.addView(tv("走哪边", 13f, sub)); layout.addView(actionSpinner)
        layout.addView(tv("或指向策略组（sing-box真生效，WireGuard用主组节点）", 13f, sub)); layout.addView(groupSpinner)
        AlertDialog.Builder(this).setTitle("添加规则").setView(layout)
            .setPositiveButton("添加") { _, _ ->
                val v = valueInput.text.toString().trim().lowercase()
                val type = RuleType.values()[typeSpinner.selectedItemPosition]
                val err = ProxyRule.validate(type, v)
                if (err != null) { toast(err); return@setPositiveButton }
                val group = if (groupSpinner.selectedItemPosition == 0) "" else groupNames[groupSpinner.selectedItemPosition]
                val rs = customRules()
                rs.add(0, ProxyRule(type, v, RuleAction.values()[actionSpinner.selectedItemPosition], group))
                saveRules(rs); LogStore.add("添加规则 $v"); render()
                if (connected) toast("规则已保存，断开重连后生效")
            }.setNegativeButton("取消", null).show()
    }

    // ---------- 导入 ----------
    private fun subUrls(): List<String> {
        val multi = (prefs.getString("subUrls", "") ?: "").lines()
            .map { it.trim() }.filter { it.isNotEmpty() }
        if (multi.isNotEmpty()) return multi.distinct()
        val single = prefs.getString("subUrl", "") ?: ""
        return if (single.isBlank()) emptyList() else listOf(single)
    }
    private fun subSourceId(url: String): String =
        "subscription:" + Integer.toHexString(url.hashCode())
    private fun sensitiveClip(label: String, text: String): ClipData {
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= 33) {
            val extras = android.os.PersistableBundle()
            extras.putBoolean("android.content.extra.IS_SENSITIVE", true)
            clip.description.extras = extras
        }
        return clip
    }
    @Suppress("LongMethod", "CyclomaticComplexMethod")
private fun importTab() {
        val hero = gradCard(3)
        hero.addView(rowOf(
            LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
                addView(tv("导入节点", 13f, blue, true))
                addView(tv("把你的节点加进来", 24f, ink, true))
                addView(tv("WireGuard / VLESS / VMess / Trojan / SS / Hysteria2 / TUIC / AnyTLS / Clash订阅都行", 14f, sub))
            }.apply { layoutParams = LinearLayout.LayoutParams(0, -2, 1f) },
            iconBadge("download", 3, 64)))
        content.addView(hero)

        val cfgInput = input("[Interface]\nPrivateKey = …\n[Peer]\nEndpoint = …", true).apply { setText(draftConfig); watch { draftConfig = it } }
        content.addView(cfgInput)
        content.addView(pillButton("导入粘贴的配置") {
            val rawText = cfgInput.text.toString()
            toast("正在解析…")
            thread {
                val (list, groups) = ConfigParser.parseAll(rawText)
                runOnUiThread {
                    if (list.isEmpty()) toast("没识别到有效配置：WireGuard配置或 vless:// 等节点链接")
                    else importWithConfirm(rawText, list, groups, "粘贴导入")
                }
            }
        })
        val urlInput = input("订阅链接 https://…（多条每行一条）", true).apply {
            setText(draftSubUrl ?: subUrls().joinToString("\n"))
            watch { draftSubUrl = it }
        }
        content.addView(urlInput)
        // 订阅流量/到期展示（subscription-userinfo）
        subUrls().forEachIndexed { i, url ->
            val info = SubUserinfo.parse(
                prefs.getString("subUserinfo_${subSourceId(url)}", null)
                    ?: if (i == 0) prefs.getString("subUserinfo", null) else null)
            if (info != null) content.addView(
                tv("订阅${i + 1}：${info.label()}", 13f, sub))
        }
        content.addView(pillButton("保存并从订阅导入") {
            val urls = urlInput.text.toString().lines()
                .map { it.trim() }.filter { it.isNotEmpty() }
            if (urls.isEmpty() || urls.any { !it.startsWith("http") }) {
                toast("订阅链接要以 http 开头（多条每行一条）"); return@pillButton
            }
            prefs.edit().putString("subUrls", urls.joinToString("\n"))
                .putString("subUrl", urls.first()).apply()
            updateSubscription(manual = true)
        })
        content.addView(pillButton("选二维码图片导入", primary = false) {
            val intent = Intent(Intent.ACTION_GET_CONTENT).apply { type = "image/*" }
            runCatching { startActivityForResult(intent, 1002) }.onFailure { toast("打不开图片选择器") }
        })
        content.addView(sectionTitle("文本配置（Surge）"))
        val cfgName = prefs.getString("configName", "默认配置") ?: "默认配置"
        content.addView(tv("当前配置：$cfgName · 代理 ${nodes.size}" +
            " · 策略组 ${allGroups().size} · 规则 ${customRules().size}", 14f, ink, true))
        content.addView(pillButton("粘贴Surge配置文本导入", primary = false) {
            val rawText = cfgInput.text.toString()
            val parsed = SurgeConfig.parse(rawText)
            if (parsed.errors.isNotEmpty() && parsed.nodes.isEmpty())
                toast("语法错误：" + parsed.errors.first())
            else {
                if (parsed.errors.isNotEmpty()) toast("部分行有误：" + parsed.errors.first())
                val hist = (prefs.getString("configHistory", "") ?: "").lines()
                    .filter { it.isNotBlank() }.toMutableList()
                hist.add(SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()).format(Date()) +
                    " 导入Surge配置 ${parsed.nodes.size}节点")
                prefs.edit().putString("configHistory",
                    hist.takeLast(20).joinToString("\n")).apply()
                if (parsed.rules.isNotEmpty()) saveRules(parsed.rules)
                if (parsed.groups.isNotEmpty()) saveGroups(parsed.groups.filter { !it.builtin })
                importWithConfirm(rawText, parsed.nodes, parsed.groups, "Surge文本导入")
            }
        })
        content.addView(pillButton("导出当前配置为Surge文本（复制）", primary = false) {
            val text = SurgeConfig.export(nodes, allGroups(), customRules())
            val cm = getSystemService(ClipboardManager::class.java)
            cm?.setPrimaryClip(sensitiveClip("qingfeng-surge", text))
            toast("已复制Surge配置文本（${text.length}字，含节点凭据别发给别人）")
        })
        content.addView(pillButton("重命名当前配置", primary = false) {
            val input = input("配置名称").apply { setText(cfgName) }
            AlertDialog.Builder(this).setTitle("重命名配置").setView(input)
                .setPositiveButton("保存") { _, _ ->
                    prefs.edit().putString("configName",
                        input.text.toString().ifBlank { "默认配置" }).apply(); render()
                }.setNegativeButton("取消", null).show()
        })
        val cfgHist = prefs.getString("configHistory", "") ?: ""
        if (cfgHist.isNotBlank()) content.addView(tv("历史版本\n$cfgHist", 13f, sub))
        content.addView(pillButton("导出配置备份（复制）", primary = false) {
            if (nodes.isEmpty()) { toast("还没有节点可导出"); return@pillButton }
            val rulesB64 = android.util.Base64.encodeToString(
                customRules().joinToString("\n") { it.serialize() }.toByteArray(), android.util.Base64.NO_WRAP)
            val groupsB64 = android.util.Base64.encodeToString(
                PolicyGroups.serialize(customGroups()).toByteArray(), android.util.Base64.NO_WRAP)
            val text = "#QINGFENG-BACKUP v1\n#QINGFENG-RULES $rulesB64\n#QINGFENG-GROUPS $groupsB64\n" +
                nodes.joinToString("\n") { it.exportText() }
            val cm = getSystemService(ClipboardManager::class.java)
            if (cm == null) { toast("复制失败：剪贴板不可用"); return@pillButton }
            cm.setPrimaryClip(sensitiveClip("qingfeng-backup", text))
            toast("已复制 ${nodes.size} 个节点（备份含节点+规则+策略组，不含DNS/订阅链接/设置；内含私钥别发给别人）")
        })
        content.addView(tv("配置只保存在本机，不上传。导出备份含私钥，请妥善保管。", 11f, faint).apply { gravity = Gravity.CENTER })
    }
    /**
     * 导入覆盖确认：备份头规则/组、Clash rules 会覆盖现有规则/组时
     * 先弹确认明示条数/不支持条数，取消则只导入节点不动规则。
     */
    @Suppress("CyclomaticComplexMethod", "LongParameterList", "LongMethod")
private fun importWithConfirm(rawText: String, list: List<NodeConfig>,
                                  groups: List<PolicyGroup>, source: String,
                                  navigate: Boolean = true,
                                  nodeSource: String? = null,
                                  onDone: (() -> Unit)? = null) {
        val (metaRules, metaGroups) = ConfigParser.parseBackupMeta(rawText)
        val clashRules = ClashRuleImport.parse(rawText,
            (allGroups().map { it.name } + groups.map { it.name }).toSet())
        val importRules = when {
            metaRules.isNotEmpty() -> metaRules
            clashRules.rules.isNotEmpty() -> clashRules.rules
            else -> emptyList()
        }
        val rulesDiffer = importRules.isNotEmpty() &&
            importRules.map { it.serialize() } !=
            customRules().map { it.serialize() }
        val groupsOverwrite = (metaGroups + groups).any { g ->
            customGroups().any { it.name == g.name } }
        fun doImport(applyMeta: Boolean) {
            if (applyMeta) {
                if (importRules.isNotEmpty()) {
                    saveRules(importRules)
                    LogStore.add("导入规则 ${importRules.size} 条" +
                        if (clashRules.unsupported > 0)
                            "（不支持 ${clashRules.unsupported} 条已跳过）" else "")
                }
                if (metaGroups.isNotEmpty()) {
                    val gs = customGroups()
                    metaGroups.forEach { g ->
                        gs.removeAll { it.name == g.name }; gs.add(g) }
                    saveGroups(gs)
                }
                when (clashRules.matchTarget.uppercase()) {
                    "DIRECT" -> prefs.edit().putString("mode", "DIRECT").apply()
                    "PROXY" -> if (mode() == ProxyMode.DIRECT)
                        prefs.edit().putString("mode", "RULE").apply()
                }
            }
            addNodes(list, source, navigate = navigate, groups = groups,
                nodeSource = nodeSource)
            onDone?.invoke()
        }
        if (!rulesDiffer && !groupsOverwrite && clashRules.total == 0) {
            doImport(applyMeta = true); return
        }
        if (connected || connecting) {
            toast("已连接/连接中：只导入节点，规则/策略组覆盖已跳过，断开后重新导入可覆盖")
            doImport(applyMeta = false); return
        }
        val msg = buildString {
            if (importRules.isNotEmpty())
                append("规则 ${importRules.size} 条将覆盖现有 ${customRules().size} 条")
            if (clashRules.unsupported > 0)
                append("；Clash 不支持规则 ${clashRules.unsupported} 条跳过")
            if (clashRules.matchTarget.isNotBlank())
                append("；MATCH→${clashRules.matchTarget}")
            if (groupsOverwrite) append("；同名策略组将被覆盖")
            append("。DOMAIN 精确域名按后缀近似。")
        }
        AlertDialog.Builder(this).setTitle("导入会覆盖规则/策略组")
            .setMessage(msg)
            .setPositiveButton("覆盖并导入") { _, _ -> doImport(true) }
            .setNegativeButton("只导入节点") { _, _ -> doImport(false) }
            .show()
    }
    @Suppress("CyclomaticComplexMethod", "LongParameterList")
private fun addNodes(list: List<NodeConfig>, source: String, navigate: Boolean = true,
                         groups: List<PolicyGroup> = emptyList(),
                         nodeSource: String? = null) {
        val group = when (source) { "订阅导入", "订阅更新" -> "订阅"; "扫码导入" -> "扫码"; else -> "手动导入" }
        list.forEach {
            if (it.group == "默认分组") it.group = group
            it.source = nodeSource ?: if (group == "订阅") "subscription" else "manual"
        }
        val existing = synchronized(nodesLock) {
            nodes.map { it.endpoint + "|" + it.configText }.toMutableSet() }
        val fresh = list.filter { existing.add(it.endpoint + "|" + it.configText) }
        synchronized(nodesLock) { nodes.addAll(fresh) }
        if (groups.isNotEmpty() && !connected && !connecting) {
            val gs = customGroups()
            groups.forEach { g -> gs.removeAll { it.name == g.name }; gs.add(g) }
            saveGroups(gs)
            LogStore.add("导入策略组 ${groups.size} 个：${groups.joinToString("、") { it.name }}")
        }
        if (selectedId == null || nodes.none { it.id == selectedId }) selectedId = nodes.firstOrNull()?.id
        saveNodes()
        LogStore.add("$source ${fresh.size} 个节点（去重跳过 ${list.size - fresh.size}）")
        toast("已导入 ${fresh.size} 个节点" + if (list.size > fresh.size) "（重复跳过 ${list.size - fresh.size}）" else "")
        if (navigate) { tab = 2; buildRoot() } else render()
    }
    @Suppress("ReturnCount", "CyclomaticComplexMethod")
private fun updateSubscription(manual: Boolean) {
        val urls = subUrls()
        if (urls.isEmpty()) { if (manual) toast("先在「导入」填订阅链接"); return }
        if (connected || connecting) {
            if (manual) toast("已连接/连接中不能更新订阅（会冲掉当前节点），先断开")
            return
        }
        if (subUpdating) { if (manual) toast("正在拉取订阅，稍等一下"); return }
        val httpUrls = urls.filter { it.startsWith("http://") }
        if (httpUrls.isNotEmpty() && manual) {
            AlertDialog.Builder(this).setTitle("明文 HTTP 订阅")
                .setMessage("有 ${httpUrls.size} 条订阅是明文 HTTP，节点可能被中间人替换。仍要拉取吗？")
                .setPositiveButton("仍要拉取") { _, _ -> updateSubsSequential(urls, manual) }
                .setNegativeButton("取消", null).show()
            return
        }
        if (httpUrls.isNotEmpty()) {
            LogStore.add("自动更新跳过明文HTTP订阅 ${httpUrls.size} 条")
            val https = urls.filter { it.startsWith("https://") }
            if (https.isEmpty()) return
            updateSubsSequential(https, manual); return
        }
        updateSubsSequential(urls, manual)
    }
    private fun updateSubsSequential(urls: List<String>, manual: Boolean) {
        subUpdating = true
        if (manual) toast("正在拉取订阅（${urls.size} 条）…")
        fun next(index: Int) {
            if (index >= urls.size) {
                subUpdating = false
                prefs.edit().putLong("subUpdatedAt", System.currentTimeMillis()).apply()
                if (manual) render()
                return
            }
            updateOneSubscription(urls[index], manual) { next(index + 1) }
        }
        next(0)
    }
    @Suppress("ThrowsCount", "TooGenericExceptionThrown", "MagicNumber",
        "LongMethod", "CyclomaticComplexMethod")
    private fun updateOneSubscription(url: String, manual: Boolean, done: () -> Unit) {
        val sourceId = subSourceId(url)
        thread {
            try {
                val conn = URL(url).openConnection() as HttpURLConnection
                val body = try {
                    conn.connectTimeout = 10000; conn.readTimeout = 20000
                    conn.setRequestProperty("User-Agent", AppVersion.UA)
                    if (conn.responseCode !in 200..299)
                        throw Exception("订阅服务器返回 ${conn.responseCode}")
                    conn.getHeaderField("subscription-userinfo")?.let {
                        prefs.edit().putString("subUserinfo_$sourceId", it)
                            .putString("subUserinfo", it).apply() }
                    conn.inputStream.use { ins ->
                        val out = java.io.ByteArrayOutputStream()
                        val buf = ByteArray(65536)
                        val deadline = System.currentTimeMillis() + 60_000L
                        while (true) {
                            if (System.currentTimeMillis() > deadline)
                                throw Exception("订阅拉取超时（60秒上限）")
                            val r = ins.read(buf); if (r < 0) break
                            out.write(buf, 0, r)
                            if (out.size() > 5 * 1024 * 1024)
                                throw Exception("订阅内容过大（>5MB）")
                        }
                        out.toString("UTF-8")
                    }
                } finally { conn.disconnect() }
                val (list, groups) = ConfigParser.parseAll(body)
                runOnUiThread {
                    if (list.isEmpty()) {
                        if (manual) toast("订阅里没识别到节点")
                        done()
                    } else if (connected || connecting) {
                        toast("拉取期间已连接，订阅更新已取消以保护当前节点")
                        done()
                    } else {
                        // 只替换本订阅 source 的旧节点，其他订阅/手动节点不动；
                        // 旧版 source=subscription 归第一条订阅
                        val isFirst = subUrls().firstOrNull() == url
                        fun isOld(n: NodeConfig) = n.source == sourceId ||
                            (isFirst && (n.source == "subscription" ||
                                (n.source.isEmpty() && n.group == "订阅")))
                        val oldSub = nodes.filter { isOld(it) }
                        list.forEach { fresh ->
                            (oldSub.firstOrNull {
                                it.name == fresh.name && it.endpoint == fresh.endpoint }
                                ?: oldSub.firstOrNull { it.name == fresh.name })
                                ?.let { old ->
                                    fresh.favorite = old.favorite
                                    fresh.remark = old.remark
                                    fresh.latencyMs = old.latencyMs
                                    fresh.latencyAt = old.latencyAt
                                    fresh.speedMbps = old.speedMbps
                                    if (old.group != "订阅") fresh.group = old.group
                                }
                        }
                        val oldSelected = nodes.firstOrNull { it.id == selectedId }
                        synchronized(nodesLock) { nodes.removeAll { isOld(it) } }
                        importWithConfirm(body, list, groups, "订阅更新",
                            navigate = manual, nodeSource = sourceId) {
                            nodes.firstOrNull {
                                it.name == oldSelected?.name &&
                                    it.endpoint == oldSelected?.endpoint
                            }?.let { selectedId = it.id; saveNodes() }
                            done()
                        }
                    }
                }
            } catch (e: Exception) {
                runOnUiThread {
                    if (manual) toast("拉取失败：${e.message}")
                    LogStore.add("订阅更新失败：${e.message}")
                    done()
                }
            }
        }
    }
    private fun maybeAutoUpdateSubscription() {
        val hours = prefs.getInt("subAutoHours", 0)
        if (hours <= 0) return
        val last = prefs.getLong("subUpdatedAt", 0)
        if (System.currentTimeMillis() - last > hours * 3600_000L)
            updateSubscription(manual = false)
    }

    // ---------- 设置 ----------
    @Suppress("LongMethod", "CyclomaticComplexMethod")
    private var eventsWarnOnly = false
    private fun eventsTab() {
        val hero = gradCard(4)
        hero.addView(tv("事件", 13f, blue, true))
        hero.addView(tv("事件日志", 24f, ink, true))
        hero.addView(tv("本地记录，不外传", 13f, sub))
        content.addView(hero)
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(chip("全部事件", !eventsWarnOnly) { eventsWarnOnly = false; render() })
        row.addView(chip("警告", eventsWarnOnly) { eventsWarnOnly = true; render() })
        content.addView(row)
        val events = (prefs.getString("eventLog", "") ?: "").lines()
            .mapNotNull { EventLog.parse(it) }.reversed()
        val shown = EventLog.filter(events, eventsWarnOnly)
        if (shown.isEmpty()) content.addView(emptyCard("暂无事件", "连接/切换/订阅更新后这里显示。") {})
        shown.take(EVENT_SHOW_MAX).forEach { e ->
            val c = whiteCard()
            val t = SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault()).format(Date(e.ts))
            val label = when (e.level) { EventLog.Level.INFO -> "信息"
                EventLog.Level.STATE -> "状态"; EventLog.Level.WARN -> "警告"
                EventLog.Level.ERROR -> "错误" }
            c.addView(tv("$label · $t", 13f,
                if (e.level == EventLog.Level.ERROR || e.level == EventLog.Level.WARN) red else blue, true))
            c.addView(tv(e.msg, 15f, ink))
            content.addView(c)
        }
    }
    private fun statsTab() {
        val hero = gradCard(1)
        hero.addView(tv("流量统计", 13f, blue, true))
        hero.addView(tv("统计日志", 24f, ink, true))
        hero.addView(tv("只存本机，不外传 · 主机为节点主机", 13f, sub))
        content.addView(hero)
        val prow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        listOf(TrafficStats.Period.TODAY to "今天",
            TrafficStats.Period.THIS_MONTH to "本月",
            TrafficStats.Period.LAST_MONTH to "上月").forEach { (p, label) ->
            prow.addView(chip(label, statsPeriod == p) { statsPeriod = p; render() })
        }
        content.addView(prow)
        val grow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        listOf(TrafficStats.GroupBy.HOST to "主机",
            TrafficStats.GroupBy.POLICY to "策略",
            TrafficStats.GroupBy.IFACE to "网络接口").forEach { (g, label) ->
            grow.addView(chip(label, statsGroup == g) { statsGroup = g; render() })
        }
        content.addView(grow)
        val entries = (prefs.getString("trafficLog", "") ?: "").lines()
            .mapNotNull { TrafficEntry.parse(it) }
        val rows = TrafficStats.aggregate(entries, statsPeriod, statsGroup)
        if (rows.isEmpty()) {
            content.addView(emptyCard("暂无统计", "连接使用后这里按流量降序显示。") {})
        }
        rows.forEach { r ->
            val c = whiteCard()
            c.addView(tv(r.key, 16f, ink, true))
            c.addView(tv("${r.requests} 次 · 总 ${fmt(r.total)} · ↓ ${fmt(r.down)} · ↑ ${fmt(r.up)}",
                14f, sub))
            content.addView(c)
        }
    }
@Suppress("LongMethod")
private fun settingsTab() {
        val hero = gradCard(4)
        hero.addView(rowOf(
            LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
                addView(tv("设置", 13f, blue, true))
                addView(tv("按你的习惯来", 24f, ink, true))
                addView(tv("DNS、IPv6、分应用、自动切换都在这里", 13f, sub))
            }.apply { layoutParams = LinearLayout.LayoutParams(0, -2, 1f) },
            iconBadge("gear", 4, 64)))
        content.addView(hero)

        content.addView(navRow("外观", "moon", 4,
            when (prefs.getString("themeMode", "system")) {
                "dark" -> "始终深色"; "light" -> "始终浅色"; else -> "跟随系统" }) {
            AlertDialog.Builder(this).setTitle("外观")
                .setItems(arrayOf("跟随系统", "始终浅色", "始终深色")) { _, w ->
                    prefs.edit().putString("themeMode",
                        listOf("system", "light", "dark")[w]).apply(); buildRoot()
                }.show()
        })
        content.addView(navRow("事件日志", "list", 2, "全部事件 / 警告筛选") { tab = 6; buildRoot() })
        content.addView(navRow("流量统计", "chart", 1, "今天/本月/上月 · 主机/策略/接口") { tab = 5; buildRoot() })
        content.addView(navRow("DNS 设置", "compass", 2, dnsLabel()) { dnsDialog() })
        content.addView(switchRow("IPv6", "globe", 1, "默认关：只用 IPv4（节点多无 IPv6 出口，开了可能没网）；TUN 仍抓 IPv6 防泄漏", prefs.getBoolean("ipv6", false)) {
            prefs.edit().putBoolean("ipv6", it).apply(); if (connected) toast("重连后生效")
        })
        content.addView(switchRow("局域网绕过", "house", 2, "打印机、路由器、NAS 等内网直连", prefs.getBoolean("lanBypass", true)) {
            prefs.edit().putBoolean("lanBypass", it).apply(); if (connected) toast("重连后生效")
        })
        val excluded = prefs.getStringSet("excludedApps", emptySet()) ?: emptySet()
        val included = prefs.getStringSet("includedApps", emptySet()) ?: emptySet()
        val perAppMode = prefs.getString("perAppMode", "exclude")
        content.addView(navRow("分应用代理", "apps", 4,
            if (perAppMode == "include") "只走VPN：已选 ${included.size} 个应用"
            else "不走VPN：已排除 ${excluded.size} 个应用") { showApps() })
        content.addView(switchRow("断线自动重连", "shield", 5, "隧道意外断开时退避重连并提醒。不要开安卓「始终开启VPN+阻止无VPN连接」：核心卡死时系统会一直阻断全部流量且App无法自恢复，只能手动关。", prefs.getBoolean("killSwitch", false)) {
            prefs.edit().putBoolean("killSwitch", it).apply()
        })
        content.addView(switchRow("故障自动切换", "refresh", 1, "连接失败时自动换下一个最快节点", prefs.getBoolean("failover", false)) {
            prefs.edit().putBoolean("failover", it).apply()
        })
        content.addView(switchRow("开机自启", "clock", 0, "开机后尝试打开清风 VPN。不可靠：多数系统拦截后台启动/VPN授权需手动确认，开机后请打开App确认。", prefs.getBoolean("bootConnect", false)) {
            prefs.edit().putBoolean("bootConnect", it).apply()
        })
        // YueLink对照：电池白名单防后台被清（国产ROM杀后台是断连主因之一）
        val pm = getSystemService(android.os.PowerManager::class.java)
        val battOk = pm?.isIgnoringBatteryOptimizations(packageName) == true
        content.addView(navRow("电池白名单", "shield", 3,
            if (battOk) "已加入，后台不易被清" else "未加入，点此加入防后台被清") {
            runCatching {
                startActivity(Intent(android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    android.net.Uri.parse("package:$packageName")))
            }.onFailure { toast("打开失败，请在系统设置里手动加白名单") }
        })
        content.addView(navRow("订阅自动更新", "refresh", 2, subAutoLabel()) { subAutoDialog() })
        content.addView(navRow("WiFi / 移动网络模式", "wifi", 1, netModeLabel()) { netModeDialog() })
        content.addView(navRow("流量统计图表", "chart", 3, "今日与近7天流量") { trafficChartDialog() })
        content.addView(navRow("连接历史", "clock", 4, "最近连接记录") { historyDialog() })
        content.addView(navRow("日志", "list", 0, "连接、测速、规则记录") { logsDialog() })
        content.addView(navRow("快捷开关与小组件", "pin", 5, "下拉磁贴 / 桌面小组件添加方法") {
            AlertDialog.Builder(this).setTitle("快捷开关与小组件")
                .setMessage("快捷磁贴：下拉通知栏 → 编辑 → 把「清风VPN」磁贴拖出来，点一下切换连接。\n\n桌面小组件：长按桌面空白处 → 小组件 → 清风VPN，拖到桌面，点按切换连接。")
                .setPositiveButton("知道了", null).show()
        })
        content.addView(navRow("隐私与合规", "shield", 2, "不收集数据 · 请遵守当地法律法规") {
            AlertDialog.Builder(this).setTitle("隐私与合规")
                .setMessage("清风 VPN 不内置任何节点、不卖节点、不收集、不上传你的数据；配置只保存在本机。\n\n请使用你自己合法取得的节点，并遵守所在国家/地区的法律法规。开发者不对违规使用负责。")
                .setPositiveButton("知道了", null).show()
        })
        content.addView(tv("清风 VPN v${AppVersion.NAME} · 节点由用户自备 · " +
            "不要开始终开启VPN+阻断", 11f, faint).apply { gravity = Gravity.CENTER })
    }
    private fun dnsLabel() = when (prefs.getString("dns", "system")) {
        "cloudflare" -> "Cloudflare 1.1.1.1（防泄漏推荐）"
        "google" -> "Google 8.8.8.8"
        "ali" -> "阿里 223.5.5.5"
        "dnspod" -> "DNSPod 119.29.29.29"
        "custom" -> "自定义 ${prefs.getString("dnsCustom", "")}"
        else -> "跟随节点配置"
    }
    private fun dnsDialog() {
        val keys = listOf("system", "cloudflare", "google", "ali", "dnspod", "custom")
        val labels = arrayOf("跟随节点配置", "Cloudflare 1.1.1.1（防DNS泄漏）", "Google 8.8.8.8",
            "阿里 223.5.5.5", "DNSPod 119.29.29.29", "自定义 DNS 服务器…",
            "加密DNS DoH：Cloudflare", "加密DNS DoH：Google", "加密DNS DoH：阿里",
            "加密DNS DoQ：阿里", "加密DNS DoH：腾讯doh.pub", "关闭加密DNS",
            "分流DNS：${if (prefs.getBoolean("dnsSplit", true)) "开（国内域名走国内DNS）" else "关"}")
        AlertDialog.Builder(this).setTitle("DNS 服务器")
            .setItems(labels) { _, which ->
                when {
                    which < keys.size - 1 -> {
                        prefs.edit().putString("dns", keys[which]).apply(); render()
                        if (connected) toast("DNS 已保存，断开重连后生效")
                    }
                    which == 5 -> textDialog("自定义 DNS（IP，多个逗号分隔）", prefs.getString("dnsCustom", "") ?: "") { v ->
                        val err = DnsValidate.validatePlainDnsList(v)
                        if (err != null) toast(err)
                        else {
                            val ips = v.split(",").map { it.trim() }.filter { it.isNotEmpty() }.distinct()
                            prefs.edit().putString("dns", "custom").putString("dnsCustom", ips.joinToString(", ")).apply()
                            render(); if (connected) toast("DNS 已保存，重连后生效")
                        }
                    }
                    which in 6..10 -> {
                        val url = listOf("https://cloudflare-dns.com/dns-query",
                            "https://dns.google/dns-query",
                            "https://dns.alidns.com/dns-query",
                            "quic://dns.alidns.com",
                            "https://doh.pub/dns-query")[which - 6]
                        prefs.edit().putString("doh", url).apply(); render()
                        toast("加密DNS已开启：$url" + if (connected) "，重连后生效" else "")
                    }
                    which == 11 -> {
                        prefs.edit().putString("doh", "").putString("dot", "").apply(); render()
                        toast("加密DNS已关闭")
                    }
                    else -> {
                        val now = !prefs.getBoolean("dnsSplit", true)
                        prefs.edit().putBoolean("dnsSplit", now).apply(); render()
                        toast("分流DNS已${if (now) "开启：国内域名走国内DNS，国外走加密/代理DNS防泄漏" else "关闭"}")
                    }
                }
            }
            .setMessage("WireGuard只支持普通DNS服务器；DoH/DoT/分流/hosts在sing-box核心真生效。")
            .setNegativeButton("取消", null).show()
    }
    private fun subAutoLabel() = when (val h = prefs.getInt("subAutoHours", 0)) {
        0 -> "关闭（手动更新）"; else -> "打开App时若超过${h}小时自动更新"
    }
    private fun subAutoDialog() {
        val opts = listOf(0, 6, 12, 24)
        AlertDialog.Builder(this).setTitle("订阅自动更新")
            .setItems(arrayOf("关闭", "每6小时", "每12小时", "每24小时")) { _, which ->
                prefs.edit().putInt("subAutoHours", opts[which]).apply(); render()
            }.show()
    }
    private fun netModeLabel(): String {
        val wifi = prefs.getString("wifiMode", ""); val mobile = prefs.getString("mobileMode", "")
        fun l(s: String?) = when (s) { "RULE" -> "规则"; "GLOBAL" -> "全局"; "DIRECT" -> "直连"; else -> "跟随当前" }
        return "WiFi：${l(wifi)} · 移动：${l(mobile)}"
    }
    private fun netModeDialog() {
        val labels = arrayOf("跟随当前", "规则模式", "全局模式", "直连模式")
        val keys = listOf("", "RULE", "GLOBAL", "DIRECT")
        AlertDialog.Builder(this).setTitle("先选网络").setItems(arrayOf("WiFi 时用", "移动网络时用")) { _, which ->
            val prefKey = if (which == 0) "wifiMode" else "mobileMode"
            AlertDialog.Builder(this).setTitle(if (which == 0) "WiFi 时用" else "移动网络时用")
                .setItems(labels) { _, i -> prefs.edit().putString(prefKey, keys[i]).apply(); render(); toast("下次打开App时按当前网络套用（已连接时不自动切换）") }
                .show()
        }.show()
    }
    private fun applyNetworkModePref() {
        runCatching {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return
            val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return
            val key = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifiMode"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobileMode"
                else -> return
            }
            val want = prefs.getString(key, "") ?: ""
            if (want.isNotEmpty() && want != prefs.getString("mode", "RULE") &&
                !(want == "DIRECT" && prefs.getBoolean("connectedFlag", false))) {
                prefs.edit().putString("mode", want).apply()
                LogStore.add("按网络自动套用模式：$want")
            }
        }
    }
    private fun trafficChartDialog() {
        val hist = (prefs.getString("trafficHist", "") ?: "").lines().filter { it.isNotBlank() }
            .mapNotNull { val p = it.split(" "); if (p.size == 2) p[0].substring(5) to (p[1].toLongOrNull() ?: 0L) else null }
            .takeLast(7)
        val view = object : View(this) {
            override fun onDraw(canvas: android.graphics.Canvas) {
                super.onDraw(canvas)
                val paint = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG)
                if (hist.isEmpty()) {
                    paint.color = sub; paint.textSize = dp(13).toFloat(); paint.typeface = inter(400, 13f)
                    canvas.drawText("暂无流量数据，连接后统计", dp(10).toFloat(), dp(40).toFloat(), paint); return
                }
                val maxV = hist.maxOf { it.second }.coerceAtLeast(1)
                val bw = width.toFloat() / (hist.size * 2)
                hist.forEachIndexed { i, (day, v) ->
                    val h = (height - dp(70)) * v.toFloat() / maxV
                    paint.color = blue
                    val left = bw * (i * 2 + 0.5f)
                    canvas.drawRoundRect(left, height - dp(44) - h, left + bw, (height - dp(44)).toFloat(), dp(8).toFloat(), dp(8).toFloat(), paint)
                    paint.color = sub; paint.textSize = dp(11).toFloat(); paint.typeface = inter(400, 11f); paint.textAlign = android.graphics.Paint.Align.CENTER
                    canvas.drawText(day, left + bw / 2, (height - dp(26)).toFloat(), paint)
                    paint.color = ink
                    canvas.drawText(fmt(v), left + bw / 2, height - dp(52) - h, paint)
                }
            }
        }
        view.layoutParams = LinearLayout.LayoutParams(-1, dp(240))
        AlertDialog.Builder(this).setTitle("近7天流量").setView(view)
            .setMessage("今日 ↓ ${fmt(prefs.getLong("todayRx", 0))} ↑ ${fmt(prefs.getLong("todayTx", 0))} · 累计 ↓ ${fmt(prefs.getLong("totalRx", 0))} ↑ ${fmt(prefs.getLong("totalTx", 0))}")
            .setPositiveButton("知道了", null).show()
    }
    private fun historyDialog() {
        val h = prefs.getString("history", "") ?: ""
        AlertDialog.Builder(this).setTitle("连接历史")
            .setMessage(if (h.isBlank()) "暂无记录" else h)
            .setPositiveButton("知道了", null)
            .setNegativeButton("清空") { _, _ -> prefs.edit().remove("history").apply() }.show()
    }
    private fun logsDialog() {
        val filters = arrayOf("全部", "连接", "测速/延迟", "规则", "订阅/导入")
        AlertDialog.Builder(this).setTitle("日志筛选").setItems(filters) { _, which ->
            logFilter = filters[which]
            toast("正在读取日志…")
            thread {
            val all = CoreLog.read(this).ifEmpty { LogStore.lines }
            val lines = all.filter { line ->
                when (logFilter) {
                    "连接" -> line.contains("连接") || line.contains("断开") || line.contains("隧道") ||
                        line.contains("模式") || line.contains("sing-box") || line.contains("TUN") || line.contains("核心")
                    "测速/延迟" -> line.contains("测速") || line.contains("延迟")
                    "规则" -> line.contains("规则")
                    "订阅/导入" -> line.contains("订阅") || line.contains("导入") || line.contains("节点")
                    else -> true
                }
            }
            runOnUiThread {
            AlertDialog.Builder(this).setTitle("日志（$logFilter）")
                .setMessage(if (lines.isEmpty()) "暂无日志" else lines.take(200).joinToString("\n"))
                .setPositiveButton("导出日志") { _, _ ->
                    val text = all.asReversed().joinToString("\n")
                    val cm = getSystemService(ClipboardManager::class.java)
                    cm?.setPrimaryClip(sensitiveClip("清风VPN日志", text))
                    runCatching {
                        startActivity(Intent.createChooser(
                            Intent(Intent.ACTION_SEND).setType("text/plain")
                                .putExtra(Intent.EXTRA_SUBJECT, "清风VPN日志")
                                .putExtra(Intent.EXTRA_TEXT, text), "导出日志"))
                    }.onFailure { toast("日志已复制到剪贴板") }
                }
                .setNegativeButton("清空全部") { _, _ -> LogStore.lines.clear(); CoreLog.clear(this) }
                .setNeutralButton("知道了", null).show()
            }
            }
        }.show()
    }
    private fun switchRow(title: String, icon: String, idx: Int, subText: String, value: Boolean,
                          onChange: (Boolean) -> Unit): LinearLayout {
        val c = whiteCard()
        c.orientation = LinearLayout.HORIZONTAL; c.gravity = Gravity.CENTER_VERTICAL
        c.background = pressable(rounded(cardBg, 24, hairline), 24)
        c.addView(iconBadge(icon, idx, 40))
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(tv(title, 16f, ink, true)); col.addView(tv(subText, 13f, sub))
        c.addView(col, LinearLayout.LayoutParams(0, -2, 1f))
        val sw = Switch(this).apply {
            isChecked = value
            thumbTintList = ColorStateList.valueOf(Color.WHITE)
            trackTintList = ColorStateList(arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
                intArrayOf(green, if (dark) Color.parseColor("#334155") else Color.parseColor("#D0D5DD")))
            setOnCheckedChangeListener { _, v -> onChange(v) } }
        c.addView(sw)
        c.setOnClickListener { sw.isChecked = !sw.isChecked }
        return c
    }
    private fun navRow(title: String, icon: String, idx: Int, subText: String, onClick: () -> Unit): LinearLayout {
        val c = whiteCard()
        c.orientation = LinearLayout.HORIZONTAL; c.gravity = Gravity.CENTER_VERTICAL
        c.background = pressable(rounded(cardBg, 24, hairline), 24)
        c.setOnClickListener { onClick() }
        c.addView(iconBadge(icon, idx, 40))
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(tv(title, 16f, ink, true)); col.addView(tv(subText, 13f, sub))
        c.addView(col, LinearLayout.LayoutParams(0, -2, 1f))
        c.addView(IconView("chevR", faint, 18))
        return c
    }
    private fun showApps() {
        AlertDialog.Builder(this).setTitle("分应用模式")
            .setItems(arrayOf(
                "不走VPN（排除所选应用，其余走VPN）",
                "只走VPN（只有所选应用走VPN）")) { _, which ->
                val mode = if (which == 0) "exclude" else "include"
                prefs.edit().putString("perAppMode", mode).apply()
                showAppsList(mode)
            }.show()
    }
    private fun showAppsList(mode: String) {
        toast("正在读取应用列表…")
        thread {
            val apps = runCatching { packageManager.getInstalledApplications(0) }
                .getOrDefault(emptyList())
                .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 &&
                    it.packageName != packageName }
                .sortedBy { packageManager.getApplicationLabel(it).toString() }
            runOnUiThread {
                if (apps.isEmpty()) { toast("没读到应用列表，稍后再试"); return@runOnUiThread }
                val key = if (mode == "include") "includedApps" else "excludedApps"
                val chosen = (prefs.getStringSet(key, emptySet()) ?: emptySet())
                    .toMutableSet()
                val names = apps.map {
                    packageManager.getApplicationLabel(it).toString() }.toTypedArray()
                val checked = apps.map { it.packageName in chosen }.toBooleanArray()
                AlertDialog.Builder(this)
                    .setTitle(if (mode == "include") "只走 VPN 的应用" else "不走 VPN 的应用（直连）")
                    .setMultiChoiceItems(names, checked) { _, which, isChecked ->
                        if (isChecked) chosen.add(apps[which].packageName)
                        else chosen.remove(apps[which].packageName)
                        prefs.edit().putStringSet(key, chosen).apply()
                    }
                    .setPositiveButton("完成") { _, _ ->
                        render()
                        if (mode == "include" && chosen.isEmpty())
                            toast("还没选应用：连接会被拦截，先选至少一个")
                        else if (connected) toast("分应用已保存，断开重连后生效")
                    }.show()
            }
        }
    }
    private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_LONG).show()
}
