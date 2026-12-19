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
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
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
    private var regionFilter = "全部地区"
    private var onlyAvailable = false
    private val expandedSettings = mutableSetOf<String>()
    private var detailTitle = ""
    private var detailBackTab = 4
    private var detailBuilder: (() -> Unit)? = null
    private var detailLogText = ""
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val expandedSubs = mutableSetOf<String>()
    private var statsPeriod = TrafficStats.Period.TODAY
    private var statsGroup = TrafficStats.GroupBy.HOST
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
    @Volatile private var clashSecret = ""
    private var reqFilter = "all"
    private var lastReqPollAt = 0L
    private var screenOn = true
    private var updateDialogShownFor = "" 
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
        const val TICK_SLOW_MS = 5000L
        const val REQ_POLL_MS = 5000L
        const val REQ_TIMEOUT_MS = 3000
        const val RECONNECT_MAX_DELAY_SEC = 60L
        const val STARTING_FRESH_MS = 50_000L
        const val PROBE_FAIL_LIMIT = 2
        const val PROBE_FAIL_LIMIT_LEGACY = 4
        const val START_TIMEOUT_SEC = 45
        const val LEGACY_START_TIMEOUT_SEC = 90
        const val PROBE_TIMEOUT_MS = 6000
        const val LEGACY_PROBE_TIMEOUT_MS = 10000
    }
    private var scrollView: ScrollView? = null
    private var draftConfig = ""
    private var draftSubUrl: String? = null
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
        @Suppress("ComplexCondition")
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
                    prefs.getBoolean("killSwitch", true) && !connecting) {
                    scheduleReconnect("WireGuard隧道断开")
                }
            }
        }
    }
    private val ticker = object : Runnable {
        @Suppress("LongMethod", "ComplexCondition", "CyclomaticComplexMethod", "MaxLineLength")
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
                    if (!manualDisconnect && prefs.getBoolean("killSwitch", true)) {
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
                                if (probeFailCount >= if (isLegacyDevice()) PROBE_FAIL_LIMIT_LEGACY else PROBE_FAIL_LIMIT) {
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
            if (tab == 0 && connected && screenOn) updateHomeLive()
            if (connected && screenOn && System.currentTimeMillis() - lastReqPollAt > REQ_POLL_MS) {
                lastReqPollAt = System.currentTimeMillis(); pollRequests()
            }
            // 后台/非首页降频：首页连接中 1 秒，其余 5 秒
            handler.postDelayed(this, if (connected && tab == 0) 1000 else TICK_SLOW_MS)
        }
    }

    // ---- 主题（参考图：浅色柔和渐变大卡片；可切深色）----
    // 设计令牌 v3.8（v3.6版式不变，只文字改小/常规不加粗/深灰）（参考悦通）：字阶 20·15.5·14·12.5·11.5 / 字重全部400常规不加粗 / 主字深灰不用纯黑 / 圆角24·16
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
    /** YueLink 式选中态：整行灰底（用户定），深色用深灰蓝。 */
    private val selectedRowBg get() =
        if (dark) Color.parseColor("#26314A") else Color.parseColor("#E8EBEF")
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
        applyLanguage()
        applyNetworkModePref()
        buildRoot()
        maybeOnboarding()
        maybeAutoCheckUpdate()
        handler.post(ticker)
        maybeAutoUpdateSubscription()
        checkSubExpiryWarning()
        SubUpdateReceiver.schedule(this, prefs.getInt("subAutoHours", 0))
        handleIntent(intent, delay = 400)
        syncExternalState()
        registerAutoRecoveryCallback()
        maybeAutoRecoverOnLaunch()
    }

    /** 自动恢复总开关：断线重连 + 故障切换，v4.2 起默认开。 */
    private fun autoRecoveryEnabled(): Boolean =
        prefs.getBoolean("killSwitch", true) || prefs.getBoolean("failover", true)

    /** 网络恢复时自动重连：之前连着、不是手动断开、授权还在才恢复，不弹授权框。 */
    private fun registerAutoRecoveryCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            @Suppress("ComplexCondition")
            override fun onAvailable(network: android.net.Network) {
                runOnUiThread {
                    if (!autoRecoveryEnabled() || manualDisconnect || connected ||
                        connecting || disconnecting) return@runOnUiThread
                    if (!prefs.getBoolean("connectedFlag", false)) return@runOnUiThread
                    if (mode() == ProxyMode.DIRECT) return@runOnUiThread
                    if (VpnService.prepare(this@MainActivity) != null)
                        return@runOnUiThread
                    LogStore.add("网络已恢复，自动恢复连接")
                    scheduleReconnect("网络恢复")
                }
            }
        }
        networkCallback = cb
        runCatching { cm.registerDefaultNetworkCallback(cb) }
            .onFailure { LogStore.add("网络恢复监听注册失败：${it.message}") }
    }

    /** 进程被杀后重开：上次是连着的、核心已不在、授权还在，自动恢复连接。 */
    @Suppress("ReturnCount", "ComplexCondition", "MagicNumber")
    private fun maybeAutoRecoverOnLaunch() {
        if (!autoRecoveryEnabled() || connected || connecting) return
        if (!prefs.getBoolean("connectedFlag", false)) return
        if (mode() == ProxyMode.DIRECT) return
        if (effectiveNode() == null) return
        if (VpnService.prepare(this) != null) {
            LogStore.add("自动恢复：VPN 授权已失效，等手动连接")
            return
        }
        handler.postDelayed({
            if (!connected && !connecting && !disconnecting && !manualDisconnect) {
                LogStore.add("自动恢复：上次连接未正常结束，正在恢复")
                toast("正在自动恢复上次连接…")
                doConnect(auto = true)
            }
        }, 900)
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
        val data = intent?.dataString
        if (data != null && (data.startsWith("nexa://") || data.startsWith("clash://") ||
                data.startsWith("clashmeta://"))) {
            intent.data = null
            handler.postDelayed({ handleDeepLink(data) }, delay)
        }
        if (disconnect && action == ControlAuth.ACTION_DISCONNECT)
            handler.postDelayed({
                if (disconnecting) manualDisconnect = true
                else if (connected || connecting) disconnect()
            }, delay)
    }
    override fun onPause() { super.onPause(); screenOn = false }
    override fun onResume() { super.onResume(); screenOn = true }
    override fun onDestroy() {
        networkCallback?.let { cb ->
            runCatching {
                getSystemService(ConnectivityManager::class.java)
                    ?.unregisterNetworkCallback(cb)
            }
        }
        networkCallback = null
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

    @Suppress("MaxLineLength", "MagicNumber")
    private fun buildRoot() {
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
            background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                if (dark) intArrayOf(Color.parseColor("#0A0F1A"), Color.parseColor("#101827"), Color.parseColor("#0A0F1A"))
                else intArrayOf(Color.parseColor("#E3EDFA"), Color.parseColor("#EDEBF6"), Color.parseColor("#F6F7F9"))) }
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this).apply { isFillViewport = true; addView(content) }
        scrollView = scroll
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        navBar = bottomNav()
        val navWrap = LinearLayout(this).apply { setPadding(dp(12), 0, dp(12), dp(4)); addView(navBar, LinearLayout.LayoutParams(-1, -2)) }
        root.addView(navWrap)
        setContentView(root)
        render()
    }

    @Deprecated("Deprecated in Java")
    @Suppress("MagicNumber")
    override fun onBackPressed() {
        if (tab == 9) { tab = detailBackTab; buildRoot() }
        else if (tab in 5..8) { tab = 4; buildRoot() } else super.onBackPressed()
    }
    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged(newConfig)
        if (::prefs.isInitialized && ::content.isInitialized) buildRoot()
    }
    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    /** libbox 核心可用架构：arm64 主包 + armeabi-v7a 老机包（荣耀5X等32位） */
    private fun isArm64() = Build.SUPPORTED_ABIS.any {
        it == "arm64-v8a" || it == "armeabi-v7a" }
    /** 老机兼容模式：32位用户空间（荣耀5X等）/API<29/低内存机。
     *  悦通(mihomo)同机可连而 Nexa 不行时走此模式：简化TUN、关Clash API、
     *  启动超时放宽、探测不误杀。 */
    private fun isLegacyDevice(): Boolean =
        Build.SUPPORTED_ABIS.none { it == "arm64-v8a" } ||
            Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
            runCatching {
                (getSystemService(android.app.ActivityManager::class.java)
                    ?.isLowRamDevice == true)
            }.getOrDefault(false)
    private fun isUdpProtocol(n: NodeConfig) =
        n.protocol in listOf("wireguard", "hysteria2", "tuic")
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
    /** 内置规则包开关：规则写在 App 里，不用下载；中国直连常开。 */
    private fun enabledRulePacks(): Set<String> =
        prefs.getStringSet("rulePacks", null) ?: BuiltinRulePacks.defaultEnabled()
    private fun setRulePack(key: String, on: Boolean) {
        val next = enabledRulePacks().toMutableSet()
        if (on) next.add(key) else next.remove(key)
        prefs.edit().putStringSet("rulePacks", next).apply()
    }
    /** 实际生效规则：我的规则优先，其后内置规则包（广告包走 adBlock 开关）。 */
    private fun effectiveRules(): List<ProxyRule> =
        customRules() + BuiltinRulePacks.rules(enabledRulePacks())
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
    private fun inter(@Suppress("UNUSED_PARAMETER") weight: Int, size: Float): Typeface {
        val weight = 400  // v3.7 用户定：字体不加粗，全局常规400
        val opsz = size.coerceIn(14f, 32f).toInt()
        return fontCache.getOrPut("$weight/$opsz") {
            runCatching {
                Typeface.Builder(assets, "fonts/InterVariable.ttf")
                    .setFontVariationSettings("'wght' $weight, 'opsz' $opsz").build()
            }.getOrNull() ?: Typeface.DEFAULT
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
    private fun tv(s: String, size: Float = 15f, color: Int = ink, @Suppress("UNUSED_PARAMETER") bold: Boolean = false): TextView =
        TextView(this).apply {
            val soft = softSize(size)
            text = I18n.tr(s); textSize = soft; setTextColor(color)
            // v3.7 用户定：字体不加粗，标题/大数字/正文全部常规400（bold参数保留兼容调用处，不再生效）
            surgeFont(400, soft)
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
        setPadding(dp(16), dp(14), dp(16), dp(14))
        layoutParams = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) }
        elevation = dp(1).toFloat()
        outlineAmbientShadowColor = if (dark) Color.BLACK else Color.parseColor("#D6DEE9")
        outlineSpotShadowColor = outlineAmbientShadowColor
    }
    private fun gradCard(@Suppress("UNUSED_PARAMETER") idx: Int, radius: Int = 24) = card(radius)
    private fun whiteCard(radius: Int = 24) = card(radius)
    /** 柔和色块图标（低饱和底+小图形，不再用高饱和渐变） */
    private fun iconTile(emoji: String, idx: Int, size: Int = 56): TextView = TextView(this).apply {
        text = emoji; textSize = if (size >= 64) 21f else 18f; gravity = Gravity.CENTER; surgeFont(400, textSize)
        background = rounded(Color.parseColor((if (dark) tileTintsDark else tileTints)[idx % 6]), 16)
        layoutParams = LinearLayout.LayoutParams(dp(size), dp(size)).apply { rightMargin = dp(14) }
    }
    private fun chip(s: String, active: Boolean = false, onClick: (() -> Unit)? = null): TextView = TextView(this).apply {
        text = I18n.tr(s); textSize = 12f; gravity = Gravity.CENTER; surgeFont(400, 12f)
        maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.END
        if (onClick != null) contentDescription = s
        setTextColor(when { active -> blue; onClick != null -> blue; else -> sub })
        val bgd = rounded(if (active) selBg else chipBg, 999)
        background = if (onClick != null) pressable(bgd, 999) else bgd
        setPadding(dp(11), dp(6), dp(11), dp(6))
        layoutParams = LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(6); topMargin = dp(6) }
        if (onClick != null) setOnClickListener { onClick() }
    }
    private fun pillButton(s: String, primary: Boolean = true, onClick: () -> Unit): Button = Button(this).apply {
        text = I18n.tr(s); textSize = 14.5f; isAllCaps = false; surgeFont(400, 14.5f)
        setTextColor(if (primary) Color.WHITE else ink)
        background = pressable(if (primary) rounded(blue, 16) else rounded(cardBg, 16, hairline), 16)
        elevation = 0f; stateListAnimator = null
        layoutParams = LinearLayout.LayoutParams(-1, dp(46)).apply { bottomMargin = dp(8) }
        setOnClickListener { onClick() }
    }
    private fun input(hint: String, multi: Boolean = false): EditText = EditText(this).apply {
        this.hint = I18n.tr(hint); setHintTextColor(faint); setTextColor(ink); textSize = 14f; surgeFont(400, 14f)
        background = rounded(fillBg, 16, hairline)
        setPadding(dp(14), dp(11), dp(14), dp(11))
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
            if (multi) InputType.TYPE_TEXT_FLAG_MULTI_LINE else 0
        if (multi) { minLines = 5; gravity = Gravity.TOP }
        layoutParams = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) }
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
        setPadding(dp(2), dp(10), 0, dp(6)) }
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
                "sun" -> { circle(12f,12f,4f)
                    for (i in 0 until 8) { val ang=Math.toRadians(i*45.0)
                        line((12+6.2*Math.cos(ang)).toFloat(),(12+6.2*Math.sin(ang)).toFloat(),
                             (12+8.4*Math.cos(ang)).toFloat(),(12+8.4*Math.sin(ang)).toFloat()) } }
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
        layoutParams = LinearLayout.LayoutParams(dp(size), dp(size)).apply { rightMargin = dp(10) }
        addView(IconView(kind, Color.parseColor(tileAccents[idx % 6]), (size * 0.58f).toInt()),
            FrameLayout.LayoutParams(-2, -2, Gravity.CENTER))
    }
    @Suppress("MagicNumber")
    private fun bottomNav(): LinearLayout {
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = rounded(cardBg, 28, hairline)
            setPadding(dp(6), dp(4), dp(6), dp(4)); elevation = dp(3).toFloat()
            outlineAmbientShadowColor = if (dark) Color.BLACK else Color.parseColor("#CBD6E4")
            outlineSpotShadowColor = outlineAmbientShadowColor
        }
        // 底部取消「导入」（用户定）：导入走首页右上角＋添加配置
        listOf(Triple("home", "首页", 0), Triple("sliders", "配置", 1),
            Triple("globe", "代理", 2), Triple("dots", "我的", 4))
            .forEach { (icon, label, i) ->
            val sel = tab == i || (i == 4 && tab in 5..9)
            val cell = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL
                background = if (sel) pressable(rounded(selBg, 22), 22) else null
                setPadding(0, dp(5), 0, dp(4))
                contentDescription = if (sel) "$label，已选中" else label
                setOnClickListener { if (tab == i) scrollView?.smoothScrollTo(0, 0) else { tab = i; buildRoot() } }
            }
            cell.addView(IconView(icon, if (sel) blue else faint, 23))
            cell.addView(tv(label, 11f, if (sel) blue else sub, sel).apply {
                gravity = Gravity.CENTER; setPadding(0, dp(2), 0, 0) })
            bar.addView(cell, LinearLayout.LayoutParams(0, -2, 1f))
        }
        return bar
    }

    @Suppress("MagicNumber")
    private fun render() {
        val keepY = scrollView?.scrollY ?: 0
        content.removeAllViews()
        content.setPadding(dp(16), dp(20), dp(16), dp(8))
        when (tab) { 0 -> home(); 1 -> rulesTab(); 2 -> nodesTab(); 3 -> importTab()
            5 -> statsTab(); 6 -> eventsTab(); 7 -> requestsTab()
            8 -> dnsSettingsTab(); 9 -> detailTab(); else -> settingsTab() }
        if (keepY > 0) scrollView?.post { scrollView?.scrollTo(0, keepY) }
    }
    private fun fmtRate(bps: Long): String = when {
        bps < 1024 -> "$bps B/s"; bps < 1048576 -> "${bps / 1024} KB/s"
        else -> "%.1f MB/s".format(bps / 1048576.0)
    }
    /** 测速颜色（用户定）：<200绿，>=200黄，无网络/超时红，未测灰。 */
    @Suppress("MagicNumber")
    private fun latencyColor(ms: Long, tested: Boolean): Int = when {
        ms in 0 until 200 -> green
        ms >= 200 -> amber
        tested -> red
        else -> faint
    }
    @Suppress("MagicNumber")
    private fun playSlideSound() {
        runCatching {
            val tg = android.media.ToneGenerator(
                android.media.AudioManager.STREAM_MUSIC, 55)
            tg.startTone(android.media.ToneGenerator.TONE_PROP_BEEP, 110)
            android.os.Handler(mainLooper).postDelayed({ tg.release() }, 300)
        }
    }
    private fun updateHomeLive() {
        val sec = ((System.currentTimeMillis() - since) / 1000).coerceAtLeast(0)
        durationTv?.text = "%02d:%02d:%02d".format(sec / 3600, sec % 3600 / 60, sec % 60)
        downTv?.text = fmtRate(downRate); upTv?.text = fmtRate(upRate)
        peakTv?.text = I18n.tr("峰值") + " ↓ ${fmtRate(peakDown)}  ↑ ${fmtRate(peakUp)}"
        chartView?.invalidate()
    }


    // ---------- 首页（Surge视觉语言：浅蓝紫底、白大圆角卡、黑粗字、蓝下载橙上传） ----------
    @Suppress("MagicNumber", "LongMethod", "CyclomaticComplexMethod", "MaxLineLength")
    private fun home() {
        // 标题
        val titleRow = rowOf(
            android.widget.ImageView(this).apply {
                // 首页 logo 用 App 图标（用户定）
                // 无背景透明 logo（用户定：不用白色背景）
                val resId = resources.getIdentifier(
                    "ic_home_logo", "drawable", packageName)
                if (resId != 0) setImageResource(resId)
                contentDescription = "Nexa VPN"
                layoutParams = LinearLayout.LayoutParams(dp(46), dp(46))
                    .apply { rightMargin = dp(10) }
                // 立体图标（用户定）：阴影+透视，首次从隐身淡入出现
                elevation = dp(6).toFloat()
                outlineAmbientShadowColor = Color.parseColor("#8AA6C8")
                outlineSpotShadowColor = outlineAmbientShadowColor
                cameraDistance = dp(420).toFloat()
                // 每15秒一次（用户定）：隐身淡入+立体翻转出现
                fun playLogo() {
                    if (!isAttachedToWindow || tab != 0) return
                    alpha = 0f; scaleX = 0.72f; scaleY = 0.72f
                    rotationY = -38f; translationY = dp(10).toFloat()
                    animate().alpha(1f).scaleX(1f).scaleY(1f).rotationY(0f)
                        .translationY(0f).setDuration(900)
                        .setInterpolator(
                            android.view.animation.DecelerateInterpolator())
                        .start()
                    handler.postDelayed({ playLogo() }, 15000)
                }
                post { playLogo() }
            },
            tv("Nexa", 34f, ink, true),
            Space(this).apply { layoutParams = LinearLayout.LayoutParams(0, -2, 1f) }
        )
        titleRow.setPadding(dp(2), dp(4), dp(2), dp(18))
        content.addView(titleRow)

        // 运行状态卡
        val status = whiteCard()
        status.orientation = LinearLayout.VERTICAL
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
        val statusRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        statusRow.addView(dot)
        val stCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        durationTv = tv(when {
            connecting -> "连接中…"
            connected -> { val sec = ((System.currentTimeMillis() - since) / 1000).coerceAtLeast(0)
                "%02d:%02d:%02d".format(sec / 3600, sec % 3600 / 60, sec % 60) }
            mode() == ProxyMode.DIRECT -> "直连模式"
            else -> "未连接"
        }, 27f, ink, true)
        durationTv?.maxLines = 1; durationTv?.ellipsize = android.text.TextUtils.TruncateAt.END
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
        statusRow.addView(stCol, LinearLayout.LayoutParams(0, -2, 1f))
        status.addView(statusRow)
        status.addView(spacer(10))
        // 节点开关：长条滑动按钮（用户定），可点按也可拖动滑块
        val power = object : View(this) {
            private var downX = 0f
            private var dragX = 0f
            override fun onDraw(canvas: android.graphics.Canvas) {
                super.onDraw(canvas)
                val paint = Paint(Paint.ANTI_ALIAS_FLAG)
                val trackColor = when {
                    connected -> green; connecting -> amber; else -> fillBg }
                paint.color = trackColor
                canvas.drawRoundRect(0f, 0f, width.toFloat(), height.toFloat(),
                    height / 2f, height / 2f, paint)
                if (!connected && !connecting) {
                    paint.style = Paint.Style.STROKE
                    paint.strokeWidth = hair().toFloat(); paint.color = hairline
                    canvas.drawRoundRect(hair() / 2f, hair() / 2f,
                        width - hair() / 2f, height - hair() / 2f,
                        height / 2f, height / 2f, paint)
                    paint.style = Paint.Style.FILL
                }
                val knobR = height / 2f - dp(4)
                val leftX = height / 2f
                val rightX = width - height / 2f
                val baseX = if (connected || connecting) rightX else leftX
                val knobX = (baseX + dragX).coerceIn(leftX, rightX)
                paint.color = Color.argb(60, 0, 0, 0)
                canvas.drawCircle(knobX, height / 2f + dp(2), knobR, paint)
                paint.color = Color.WHITE
                canvas.drawCircle(knobX, height / 2f, knobR, paint)
                // 电源符号
                val iconColor = when {
                    connected -> green; connecting -> amber; else -> sub }
                paint.color = iconColor
                paint.style = Paint.Style.STROKE
                paint.strokeWidth = dp(3).toFloat()
                paint.strokeCap = Paint.Cap.ROUND
                val r = knobR * 0.42f
                canvas.drawArc(knobX - r, height / 2f - r + dp(2),
                    knobX + r, height / 2f + r + dp(2), -55f, 290f, false, paint)
                canvas.drawLine(knobX, height / 2f - r - dp(2),
                    knobX, height / 2f + dp(2), paint)
                paint.style = Paint.Style.FILL
                // 提示文字在滑块对侧
                val label = when {
                    connected -> "已连接 · 滑动断开"
                    connecting -> "连接中… · 点按取消"
                    else -> "滑动连接"
                }
                paint.color = if (connected || connecting) Color.WHITE else sub
                paint.textSize = dp(12).toFloat()
                paint.typeface = android.graphics.Typeface.DEFAULT_BOLD
                paint.textAlign = Paint.Align.CENTER
                val textX = if (connected || connecting)
                    (width - height) / 2f else (width + height) / 2f
                val fm = paint.fontMetrics
                canvas.drawText(I18n.tr(label), textX,
                    height / 2f - (fm.ascent + fm.descent) / 2f, paint)
            }
            override fun onTouchEvent(e: android.view.MotionEvent): Boolean {
                when (e.action) {
                    android.view.MotionEvent.ACTION_DOWN -> {
                        downX = e.x; dragX = 0f
                        parent?.requestDisallowInterceptTouchEvent(true)
                    }
                    android.view.MotionEvent.ACTION_MOVE -> {
                        dragX = e.x - downX; invalidate()
                    }
                    android.view.MotionEvent.ACTION_UP -> {
                        val moved = dragX
                        dragX = 0f; invalidate()
                        val wantOn = moved > dp(40)
                        val wantOff = moved < -dp(40)
                        when {
                            kotlin.math.abs(moved) < dp(10) ->
                                { playSlideSound(); toggle() }
                            wantOn && !connected && !connecting ->
                                { playSlideSound(); toggle() }
                            wantOff && (connected || connecting) ->
                                { playSlideSound(); toggle() }
                        }
                        performClick()
                    }
                    android.view.MotionEvent.ACTION_CANCEL -> {
                        dragX = 0f; invalidate()
                    }
                }
                return true
            }
            override fun performClick(): Boolean {
                super.performClick(); return true
            }
        }.apply {
            contentDescription = if (connected) "断开连接" else "滑动连接"
            isClickable = true
            elevation = dp(3).toFloat()
        }
        // 启动拖动条（用户定）：居中，长度在2/3宽基础上增1/4（→5/6宽），高度54dp
        val powerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL }
        powerRow.addView(Space(this), LinearLayout.LayoutParams(0, dp(54), 1f))
        powerRow.addView(power, LinearLayout.LayoutParams(0, dp(54), 10f))
        powerRow.addView(Space(this), LinearLayout.LayoutParams(0, dp(54), 1f))
        status.addView(powerRow)
        val curNode = nodes.firstOrNull { it.id == connectedNodeId } ?: selected()
        val nodeRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(2), dp(7), dp(2), 0)
        }
        nodeRow.addView(tv(curNode?.name ?: "暂无节点", 13f, ink, true)
            .apply { maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END },
            LinearLayout.LayoutParams(0, -2, 1f))
        val nodeLat = curNode?.latencyMs ?: -1
        nodeRow.addView(tv(when {
            nodeLat >= 0 -> "$nodeLat ms"
            (curNode?.latencyAt ?: 0) > 0 -> "超时"
            else -> "未测" }, 13f,
            latencyColor(nodeLat, (curNode?.latencyAt ?: 0) > 0), true))
        status.addView(nodeRow)
        content.addView(status)

        // YueLink 式模式分段：规则 / 全局 / 直连，选中深色块
        val modeSeg = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = rounded(fillBg, 16, hairline)
            setPadding(dp(3), dp(3), dp(3), dp(3))
            layoutParams = LinearLayout.LayoutParams(-1, -2)
                .apply { bottomMargin = dp(8) }
        }
        listOf(ProxyMode.RULE to "规则", ProxyMode.GLOBAL to "全局",
            ProxyMode.DIRECT to "直连").forEach { (m, label) ->
            val sel = mode() == m
            val seg = tv(label, 13f, if (sel) Color.WHITE else sub, true).apply {
                gravity = Gravity.CENTER
                setPadding(0, dp(7), 0, dp(7))
                background = if (sel) pressable(
                    rounded(if (dark) blue else Color.parseColor("#1F2937"), 16), 16)
                    else pressable(rounded(Color.TRANSPARENT, 16), 16)
                contentDescription = "出站模式 $label" + if (sel) "，已选中" else ""
                setOnClickListener { setMode(m) }
            }
            modeSeg.addView(seg, LinearLayout.LayoutParams(0, -2, 1f))
        }
        content.addView(modeSeg)

        // 活动卡
        val act = whiteCard()
        act.addView(tv("活动", 15f, sub, true))
        act.addView(spacer(5))
        val rateRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val downCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        downCol.addView(tv("↓ 下载", 14f, blue, true))
        downTv = tv(fmtRate(downRate), 23f, ink, true); downCol.addView(downTv)
        val upCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        upCol.addView(tv("↑ 上传", 14f, amber, true))
        upTv = tv(fmtRate(upRate), 23f, ink, true); upCol.addView(upTv)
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
                // v4.0 粗圆柱上下双排：30组（每组2秒聚合），上蓝下载/下橙上传，间距加大
                val groups = 30
                val slot = width.toFloat() / groups
                val barW = (slot * 0.52f).coerceAtLeast(dp(3).toFloat())
                paint.color = hairline; paint.strokeWidth = hair().toFloat()
                canvas.drawLine(0f, midY, width.toFloat(), midY, paint)
                for (i in 0 until groups) {
                    val x = slot * i + slot / 2
                    val a = samples.getOrNull(i * 2 - (60 - samples.size))
                    val b = samples.getOrNull(i * 2 + 1 - (60 - samples.size))
                    val dV = maxOf(a?.first ?: 0L, b?.first ?: 0L)
                    val uV = maxOf(a?.second ?: 0L, b?.second ?: 0L)
                    val dH = maxOf((height / 2f - dp(8)) * (dV / maxV), dp(3).toFloat())
                    val uH = maxOf((height / 2f - dp(8)) * (uV / maxV), dp(3).toFloat())
                    paint.color = Color.parseColor("#2E90FA")
                    canvas.drawRoundRect(x - barW / 2, midY - dp(4) - dH, x + barW / 2,
                        midY - dp(4), barW / 2, barW / 2, paint)
                    paint.color = amber
                    canvas.drawRoundRect(x - barW / 2, midY + dp(4), x + barW / 2,
                        midY + dp(4) + uH, barW / 2, barW / 2, paint)
                }
            }
        }
        chartView!!.layoutParams = LinearLayout.LayoutParams(-1, dp(62)).apply { topMargin = dp(5); bottomMargin = dp(3) }
        act.addView(chartView)
        val axisRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        axisRow.addView(tv("-60 s", 11f, faint), LinearLayout.LayoutParams(0, -2, 1f))
        peakTv = tv("峰值 ↓ ${fmtRate(peakDown)}  ↑ ${fmtRate(peakUp)}", 11f, faint)
        axisRow.addView(peakTv)
        axisRow.addView(tv("现在", 11f, faint).apply { gravity = Gravity.END }, LinearLayout.LayoutParams(0, -2, 1f))
        act.addView(axisRow)
        act.addView(spacer(7))
        val statRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun stat(label: String, value: String): LinearLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(tv(label, 12f, sub)); addView(tv(value, 17f, ink, true))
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
        val ipv6On = prefs.getBoolean("ipv6", false)
        netHead.addView(chip("IPv4", !ipv6On) {
            prefs.edit().putBoolean("ipv6", false).apply()
            toast("已选 IPv4" + if (connected) "，重连后生效" else "")
            render() })
        netHead.addView(chip("IPv6", ipv6On) {
            prefs.edit().putBoolean("ipv6", true).apply()
            toast("已选 IPv6（节点无 IPv6 出口可能没网）" +
                if (connected) "，重连后生效" else "")
            render() })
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
                    isUdpProtocol(n) ->
                        toast("UDP 协议测不了 TCP 延迟，连接成功后自动回填")
                    else -> { netRefreshing = true; toast("正在测延迟…")
                        thread {
                            val (_, gw) = localIpAndGateway()
                            if (gw != "—") prefs.edit().putLong(
                                "gatewayLatency", pingIcmp(gw)).apply()
                            n.latencyMs = pingNode(n)
                            n.latencyAt = System.currentTimeMillis(); saveNodes()
                            runOnUiThread { netRefreshing = false; toast(if (n.latencyMs >= 0) "${n.name} 延迟 ${n.latencyMs} ms" else "测不到延迟，节点可能不通"); render() } } }
                }
            }
        })
        net.addView(netHead)
        net.addView(spacer(8))
        val netRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val netCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        netCol.addView(tv("SSID", 13f, sub))
        netCol.addView(tv(ssidLabel(), 20f, ink, true).apply {
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END })
        val outCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        outCol.addView(tv("出站", 13f, sub))
        outCol.addView(tv((when (mode()) {
            ProxyMode.RULE -> "规则判定"
            ProxyMode.GLOBAL -> "全局代理"
            ProxyMode.DIRECT -> "全部直连" }) + "  ⌄", 20f, ink, true))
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
                paint.color = cardBg
                canvas.drawCircle(width / 3f, y, dp(6).toFloat(), paint)
                paint.color = blue; paint.style = android.graphics.Paint.Style.STROKE
                paint.strokeWidth = dp(2).toFloat() + 1f
                canvas.drawCircle(width / 3f, y, dp(6).toFloat(), paint)
                paint.style = android.graphics.Paint.Style.FILL
                paint.color = cardBg; canvas.drawCircle(width - dp(10).toFloat(), y, dp(6).toFloat(), paint)
                paint.color = blue; paint.style = android.graphics.Paint.Style.STROKE; paint.strokeWidth = dp(2).toFloat() + 1f
                canvas.drawCircle(width - dp(10).toFloat(), y, dp(6).toFloat(), paint)
            }
        }
        line.layoutParams = LinearLayout.LayoutParams(-1, dp(36))
        net.addView(line)
        val devRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        devRow.addView(tv("设备", 13f, ink), LinearLayout.LayoutParams(0, -2, 1f))
        val gwLat = prefs.getLong("gatewayLatency", -1)
        devRow.addView(tv("网关 ${if (gwLat >= 0) "$gwLat ms" else "—"}",
            13f, sub), LinearLayout.LayoutParams(0, -2, 1f))
        val lat = selected()?.latencyMs ?: -1
        val latAt = selected()?.latencyAt ?: 0
        devRow.addView(tv("互联网  " + when {
            lat >= 0 -> "$lat ms"
            latAt > 0 -> "失败"
            else -> "—" }, 13f,
            if (latAt > 0 && lat < 0) red else sub))
        net.addView(devRow)
        net.addView(spacer(10))
        val (localIp, gateway) = localIpAndGateway()
        val ipRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL }
        ipRow.addView(tv("本地 IP  $localIp", 13f, sub).apply { maxLines = 1 },
            LinearLayout.LayoutParams(0, -2, 1f))
        ipRow.addView(tv("网关  $gateway", 13f, sub).apply { maxLines = 1 })
        net.addView(ipRow)
        val extIp = prefs.getString("extIpInfo", "点此检测") ?: ""
        net.addView(tv("外部 IP  $extIp", 13f, blue).apply {
            setPadding(0, dp(6), 0, 0)
            contentDescription = "外部IP $extIp，点按检测"
            setOnClickListener {
                toast("正在检测外部IP…")
                thread {
                    val info = detectExternalIp()
                    if (info != null)
                        prefs.edit().putString("extIpInfo", info).apply()
                    runOnUiThread {
                        if (info == null)
                            toast("检测失败：网络不通或查询服务无响应，保留上次结果")
                        render() }
                }
            }
        })
        content.addView(net)
        val diag = whiteCard()
        diag.orientation = LinearLayout.HORIZONTAL
        diag.gravity = Gravity.CENTER_VERTICAL
        diag.background = pressable(rounded(cardBg, 24, hairline), 24)
        diag.addView(iconBadge("shield", 3, 40))
        val diagCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        diagCol.addView(tv("连接诊断", 15f, ink, true))
        diagCol.addView(tv("连不上先点这里，一键检查并修复", 13f, sub))
        diag.addView(diagCol, LinearLayout.LayoutParams(0, -2, 1f))
        diag.addView(IconView("chevR", faint, 18))
        diag.setOnClickListener { runDiagnostics() }
        content.addView(diag)
        content.addView(tv("不内置节点 · 不收集数据 · 配置只存本机", 11f, faint).apply { gravity = Gravity.CENTER })
    }
    /**
     * 外部 IP 多源检测：旧版只查 ipapi.co 一家，无 UA 易被限流 403、
     * 国内直连又常超时，一失败就报检测失败。现在依次试：连接时经
     * 代理入口查 Cloudflare trace（真出口）→ 直连 trace → ipify →
     * ipapi.co（带 UA）→ ip-api，任一成功即用。
     */
    @Suppress("MagicNumber", "ReturnCount", "CyclomaticComplexMethod")
    private fun detectExternalIp(): String? {
        fun httpGet(url: String): String? = runCatching {
            val conn = java.net.URL(url).openConnection()
                as java.net.HttpURLConnection
            try {
                conn.connectTimeout = 6000; conn.readTimeout = 6000
                conn.setRequestProperty("User-Agent", AppVersion.UA)
                conn.setRequestProperty("Accept", "application/json,text/plain")
                if (conn.responseCode !in 200..299) null
                else conn.inputStream.bufferedReader().readText()
            } finally { conn.disconnect() }
        }.getOrNull()
        // 1) 已连接：经代理入口查，显示真出口
        if (connected && mixedPassword.isNotEmpty()) {
            val viaProxy = runCatching {
                Socks5.connect("127.0.0.1", SingBoxConfig.MIXED_PORT,
                    mixedUser, mixedPassword, "1.1.1.1", 443, 6000).use { socket ->
                    val (_, ins, _) = Socks5.httpGet(socket, "1.1.1.1", 443,
                        "/cdn-cgi/trace", true, 6000)
                    ExternalIp.parseTrace(ins.bufferedReader().readText())
                }
            }.getOrNull()
            if (viaProxy != null) return "$viaProxy · 代理出口"
            LogStore.add("外部IP经代理查询失败，改直连多源")
        }
        // 2) 直连多源
        httpGet("https://1.1.1.1/cdn-cgi/trace")
            ?.let { ExternalIp.parseTrace(it) }?.let { return it }
        httpGet("https://api.ipify.org?format=json")
            ?.let { ExternalIp.parseJson(it) }?.let { return it }
        httpGet("https://ipapi.co/json/")
            ?.let { ExternalIp.parseJson(it) }?.let { return it }
        httpGet("http://ip-api.com/json/?fields=status,country,isp,query")
            ?.let { ExternalIp.parseJson(it) }?.let { return it }
        LogStore.add("外部IP检测全部来源失败")
        return null
    }
    private fun modeDialog() {
        openDetail("出站模式") {
            ProxyMode.values().forEach { m ->
                choiceRow("${m.label}（${m.desc}）", mode() == m) {
                    setMode(m); render() }
            }
        }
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
    private fun ssidLabel(): String {
        val ssid = runCatching {
            val wm = applicationContext.getSystemService(
                android.net.wifi.WifiManager::class.java)
            @Suppress("DEPRECATION")
            wm?.connectionInfo?.ssid?.trim('"')
        }.getOrNull()
        return if (!ssid.isNullOrBlank() && ssid != "<unknown ssid>") ssid
            else networkType()
    }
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
        if (effectiveNode() == null) { toast("先导入节点"); tab = 3; buildRoot(); return }
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED) {
            runCatching { requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 1003) }
        }
        val prep = VpnService.prepare(this)
        if (prep != null) {
            // 同机悦通等其他VPN开着时系统只允许一个VPN：必须先断开它再允许切换
            LogStore.add("VPN授权未授予/需切换：如悦通等其他VPN开着，先断开它")
            toast("如悦通等其他VPN开着，先断开它，再点允许")
            startActivityForResult(prep, 1001)
        } else doConnect()
    }
@Suppress("CyclomaticComplexMethod", "LongMethod", "MagicNumber")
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
                        while (maxOf(bounds.outWidth, bounds.outHeight) / sample > 2000) sample *= 2
                        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
                        val bmp = contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
                            ?: return@runCatching null
                        val pixels = IntArray(bmp.width * bmp.height)
                        bmp.getPixels(pixels, 0, bmp.width, 0, 0, bmp.width, bmp.height)
                        val source = RGBLuminanceSource(bmp.width, bmp.height, pixels)
                        // 截图里的码常偏小/反色/对比低：TRY_HARDER + 多种二值化 + 反色逐个试
                        val hints = mapOf(
                            DecodeHintType.TRY_HARDER to true,
                            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))
                        val reader = MultiFormatReader().apply { setHints(hints) }
                        val decoded = listOf(
                            { reader.decode(BinaryBitmap(HybridBinarizer(source))).text },
                            { reader.decode(BinaryBitmap(GlobalHistogramBinarizer(source))).text },
                            { reader.decode(BinaryBitmap(HybridBinarizer(source.invert()))).text }
                        ).firstNotNullOfOrNull { runCatching(it).getOrNull() }
                        bmp.recycle()
                        decoded
                    }.getOrNull()
                    val parsed = if (text.isNullOrBlank()) null
                        else ConfigParser.parseAll(text)
                    val surge = if (parsed == null || parsed.first.isNotEmpty()) null
                        else SurgeConfig.parse(text!!)
                    runOnUiThread {
                        when {
                            text.isNullOrBlank() || parsed == null ->
                                toast("没识别到二维码，换一张清晰的图试试")
                            parsed.first.isNotEmpty() ->
                                importWithConfirm(text, parsed.first, parsed.second, "扫码导入")
                            surge != null && surge.nodes.isNotEmpty() ->
                                importWithConfirm(text, surge.nodes, surge.groups,
                                    "扫码导入", surgeRules = surge.rules)
                            // 码里是订阅链接/深链接：离线导入不了节点，给订阅导入入口
                            V41.classifyClipboard(text) == V41.ClipKind.SUB_URL ||
                                V41.parseDeepLink(text) != null -> {
                                val url = V41.parseDeepLink(text)
                                    ?.removePrefix("link:") ?: text.trim()
                                AlertDialog.Builder(this@MainActivity)
                                    .setTitle(I18n.tr("导入订阅？"))
                                    .setMessage("二维码里是订阅链接：${V41.maskUrl(url)}\n" +
                                        "导入会保存并联网拉取节点；没网时请改用节点链接/配置二维码。")
                                    .setPositiveButton(I18n.tr("导入")) { _, _ ->
                                        val urls = (subUrls() + url).distinct()
                                        prefs.edit().putString("subUrls", urls.joinToString("\n"))
                                            .putString("subUrl", urls.first()).apply()
                                        updateSubscription(manual = true)
                                    }.setNegativeButton(I18n.tr("取消"), null).show()
                            }
                            else -> toast("二维码里不是节点配置/链接")
                        }
                    }
                }
            }
            1004 -> { // 文件导入：读文本配置（限 2MB 防大文件 OOM）
                val uri = data?.data ?: return
                thread {
                    val text = runCatching {
                        contentResolver.openInputStream(uri)?.use { ins ->
                            val bytes = ins.readBytes()
                            if (bytes.size > 2 * 1024 * 1024) null
                            else String(bytes, Charsets.UTF_8)
                        }
                    }.getOrNull()
                    runOnUiThread {
                        if (text.isNullOrBlank())
                            toast("文件读不了或超过 2MB，换配置文件试试")
                        else importText(text, "文件导入")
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
        val failover = prefs.getBoolean("failover", true) ||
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
                    showConnectFailDialog(node.name, reason)
                }
            }
        }
    }
    /** 连接失败弹窗：原因+最近核心日志一屏看清，可复制发给开发者定位
     *  （老机连不上时 toast 一闪而过，用户说不清停在哪一步） */
    private fun showConnectFailDialog(nodeName: String, reason: String) {
        if (isFinishing) return
        val lines = runCatching { CoreLog.read(this).take(18).reversed() }
            .getOrDefault(emptyList())
        val msg = "节点：$nodeName\n原因：$reason\n" +
            "设备：${Build.MANUFACTURER} ${Build.MODEL} " +
            "Android ${Build.VERSION.RELEASE}(API${Build.VERSION.SDK_INT}) " +
            "ABI=${Build.SUPPORTED_ABIS.joinToString(",")}\n\n" +
            if (lines.isEmpty()) "暂无核心日志" else lines.joinToString("\n")
        runCatching {
            AlertDialog.Builder(this)
                .setTitle("连接失败")
                .setMessage(msg)
                .setPositiveButton("复制日志") { _, _ ->
                    runCatching {
                        val cm = getSystemService(
                            android.content.ClipboardManager::class.java)
                        cm?.setPrimaryClip(android.content.ClipData
                            .newPlainText("Nexa连接失败日志", msg))
                        toast("日志已复制")
                    }
                }
                .setNegativeButton("知道了", null).show()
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
        // v4.1：WG 降为 sing-box 出口（域名规则/强制代理/拒绝真生效）；
        // 非 arm64 无 libbox 时回退 GoBackend 原生隧道
        if (node.protocol != "wireguard" || isArm64()) {
            doConnectSingBox(node, tried, myAttempt); return }
        connecting = true; render()
        thread {
            try {
                // 自定义直连域名：连接前解析成IP排除（域名规则的真生效方案）
                val directIps = mutableListOf<String>()
                if (mode() == ProxyMode.RULE) {
                    effectiveRules().filter { it.action == RuleAction.DIRECT &&
                        it.type == RuleType.DOMAIN_SUFFIX }.forEach { r ->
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
    @Suppress("LongMethod", "CyclomaticComplexMethod", "ReturnCount", "MagicNumber")
    private fun doConnectSingBox(node: NodeConfig, tried: Set<String> = emptySet(), myAttempt: Int = attemptId) {
        // 早期失败也走故障转移：脏节点/不支持节点不能卡死整条转移链
        val pn = if (node.protocol == "wireguard")
            ProxyNode("wireguard", node.name,
                node.endpoint.substringBeforeLast(":").trim('[', ']'),
                node.endpoint.substringAfterLast(":").toIntOrNull() ?: 51820)
        else proxyNodeFromJson(node.configText) ?: run {
            connecting = false
            LogStore.add("连接失败 ${node.name}：节点数据损坏")
            failoverOrStop(node, tried, myAttempt, "节点数据损坏")
            return
        }
        if (!isArm64()) {
            connecting = false
            LogStore.add("连接失败 ${node.name}：本机架构无 libbox 核心")
            failoverOrStop(node, tried, myAttempt, "本机架构核心不可用")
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
        val effRules = effectiveRules()
        val groupOutbounds = effRules.map { it.group }.filter { it.isNotBlank() }.distinct()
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
        val missingGroups = effRules.map { it.group }.filter { it.isNotBlank() }
            .distinct().filter { it !in groupOutbounds }
        if (missingGroups.isNotEmpty())
            toast("规则指向的策略组不可用（${missingGroups.joinToString("、")}），相关规则按普通代理走")
        // 每会话随机 mixed 凭据（审查#1）+ 本次连接 session 标识（审查#2）
        val legacy = isLegacyDevice()
        mixedUser = "qf" + java.util.UUID.randomUUID().toString().take(8)
        mixedPassword = java.util.UUID.randomUUID().toString().replace("-", "")
        // 老机兼容：不开 Clash API（少一个监听端口/失败点，请求列表老机降级）
        clashSecret = if (legacy) ""
            else java.util.UUID.randomUUID().toString().replace("-", "")
        LogStore.add("连接设备：${Build.MANUFACTURER} ${Build.MODEL} " +
            "API${Build.VERSION.SDK_INT} ABI=${Build.SUPPORTED_ABIS.joinToString(",")} " +
            "老机兼容=$legacy 节点协议=${node.protocol}")
        val clientSession = "a$myAttempt-" + java.util.UUID.randomUUID().toString().take(8)
        val config = runCatching {
            SingBoxConfig.build(pn, mode(), effRules, dnsOptions(), groupOutbounds,
                ruleSetDir = java.io.File(filesDir, "rulesets").absolutePath,
                lanBypass = prefs.getBoolean("lanBypass", true),
                mixedUser = mixedUser, mixedPassword = mixedPassword,
                ipv6 = prefs.getBoolean("ipv6", false), clashSecret = clashSecret,
                lanShare = prefs.getBoolean("lanShare", false),
                lanUser = prefs.getString("lanUser", "nexa") ?: "nexa",
                lanPassword = prefs.getString("lanPassword", "") ?: "",
                adBlock = prefs.getBoolean("adBlock", false),
                // 内置规则包已展开进 effRules，旧预置域名表关掉，开关才真生效
                presetProxyDomains = emptyList(),
                wgConfigText = if (node.protocol == "wireguard") node.configText else "",
                legacyDevice = legacy)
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
        // 轮询核心进程写的状态文件：新机最长45秒，老机90秒（荣耀5X首次加载
        // 76MB核心+解析配置慢，45秒误判超时并杀核心，永远连不上）
        val timeoutSec = if (legacy) LEGACY_START_TIMEOUT_SEC else START_TIMEOUT_SEC
        val deadline = startTs + timeoutSec * 1000L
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
                                // 探测不通不再拆隧道：悦通(mihomo)不做探测、连上就能用，
                                // Nexa 探测目标被节点拦截/老机慢都会误判并拆掉已建好的
                                // TUN，用户表现为“直接不能打开节点”。保持连接并明示，
                                // 能不能上网以浏览为准；运行期探活连续失败才转移。
                                LogStore.add("核心已启动但出站探测未通过 ${node.name}：" +
                                    "保持连接，请打开网页试（节点参数问题时网页也打不开）")
                                connected = true
                                reconnectAttempts = 0; probeFailCount = 0
                                lastProbeAt = System.currentTimeMillis()
                                since = System.currentTimeMillis(); rx = 0; tx = 0
                                lastRx = 0; lastTx = 0
                                rateSamples.clear(); peakDown = 0; peakUp = 0
                                prefs.edit().putLong("connectSince", since).apply()
                                selectedId = node.id; connectedNodeId = node.id; saveNodes()
                                addHistory("连接 ${node.name}（${node.protocol.uppercase()}·${mode().label}·探测未通过）")
                                toast("已连接，探测未通过，请打开网页试")
                                syncExternalState(); render()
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
                    LogStore.add("连接超时 ${node.name}：核心 ${timeoutSec} 秒未回报成功，最后步骤：$lastStep")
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
            Triple("cp.cloudflare.com", httpPort, false),
            Triple("www.google.com", httpsPort, true),
            Triple("connectivitycheck.gstatic.com", httpPort, false))
        val probeTimeout = if (isLegacyDevice()) LEGACY_PROBE_TIMEOUT_MS else PROBE_TIMEOUT_MS
        for ((host, port, https) in targets) {
            val ok = runCatching {
                Socks5.connect("127.0.0.1", SingBoxConfig.MIXED_PORT,
                    mixedUser, mixedPassword, host, port, probeTimeout).use { socket ->
                    val (code, _, _) = Socks5.httpGet(socket, host, port,
                        "/generate_204", https, probeTimeout)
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
    @Suppress("MagicNumber", "MaxLineLength")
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
        if (connected && !prefs.getBoolean("batteryGuideShown", false)) {
            prefs.edit().putBoolean("batteryGuideShown", true).apply()
            val pm = getSystemService(android.os.PowerManager::class.java)
            if (pm?.isIgnoringBatteryOptimizations(packageName) != true)
                handler.postDelayed({
                    if (!isFinishing) AlertDialog.Builder(this)
                        .setTitle(I18n.tr("防后台被清"))
                        .setMessage(I18n.tr("国产手机容易杀后台导致断连。建议把 Nexa 加入电池白名单，并在系统设置里允许自启动（小米/华为/OPPO/vivo 在应用管理里）。"))
                        .setPositiveButton(I18n.tr("去加入白名单")) { _, _ ->
                            runCatching { startActivity(Intent(
                                android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                android.net.Uri.parse("package:$packageName"))) }
                        }.setNegativeButton(I18n.tr("知道了"), null).show()
                }, 800)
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
    @Suppress("CyclomaticComplexMethod", "NestedBlockDepth", "LongMethod", "MagicNumber")
    private fun subscriptionSection() {
        // 订阅分组单列、小字体（用户定）；下面展开的节点两列。
        // 测速/排序不在订阅分组上面，移到节点区上方（nodesTab 节点头行）。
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
        if (subGroups.isEmpty()) return
        content.addView(sectionTitle("订阅分组"))
        // 单列：每行一个分组卡全宽；展开的节点在该组下方两列
        subGroups.forEach { (label, members) ->
            val expanded = label in expandedSubs
            val head = whiteCard()
            head.setPadding(dp(10), dp(8), dp(10), dp(8))
            head.background = pressable(rounded(
                if (expanded) selBg else cardBg, 16, hairline), 16)
            head.layoutParams = LinearLayout.LayoutParams(-1, -2)
                .apply { bottomMargin = dp(6) }
            head.addView(tv((if (expanded) "▾ " else "▸ ") + label,
                12f, ink, true).apply {
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END })
            head.addView(tv("${members.size} 个节点", 11f, sub))
            val subIdx = label.substringAfter("订阅")
                .substringBefore(" ").toIntOrNull()
            if (subIdx != null && subIdx in 1..subUrls().size) {
                val url = subUrls()[subIdx - 1]
                val info = SubUserinfo.parse(
                    prefs.getString("subUserinfo_${subSourceId(url)}", null)
                        ?: if (subIdx == 1)
                            prefs.getString("subUserinfo", null) else null)
                if (info != null) head.addView(tv(info.label(), 11f,
                    if (info.isLow()) red else sub, info.isLow()))
            }
            head.setOnClickListener {
                if (expanded) expandedSubs.remove(label)
                else expandedSubs.add(label)
                render()
            }
            content.addView(head)
            if (expanded) {
                content.addView(tv(label, 12f, sub, true).apply {
                    setPadding(dp(2), dp(2), 0, dp(4)) })
                val shownMembers = NodeInsights.filter(
                    members, regionFilter, onlyAvailable, selected()?.id)
                // 节点两列
                shownMembers.chunked(2).forEach { mpair ->
                    val mrow = LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL }
                    mpair.forEachIndexed { idx, n ->
                        val sel = n.id == selected()?.id
                        val stale = n.latencyMs >= 0 &&
                            SpeedMath.freshLatency(n) < 0
                        val cell = LinearLayout(this).apply {
                            orientation = LinearLayout.VERTICAL
                            background = pressable(
                                rounded(if (sel) selectedRowBg else cardBg,
                                    14, if (sel) null else hairline), 14)
                            setPadding(dp(9), dp(6), dp(9), dp(6))
                            layoutParams =
                                LinearLayout.LayoutParams(0, -2, 1f).apply {
                                    if (idx == 0 && mpair.size == 2)
                                        rightMargin = dp(6)
                                    bottomMargin = dp(6) }
                            contentDescription = "节点 ${n.name}" +
                                if (sel) "，已选中" else ""
                            setOnClickListener { switchTo(n) }
                            setOnLongClickListener { nodeMenu(n); true }
                        }
                        cell.addView(tv(n.name, 12f, ink, true).apply {
                            maxLines = 1
                            ellipsize =
                                android.text.TextUtils.TruncateAt.END })
                        cell.addView(tv(when {
                            n.latencyMs >= 0 -> "${n.latencyMs} ms" +
                                if (stale) " 过期" else ""
                            n.latencyAt > 0 -> "超时"
                            else -> "—"
                        }, 11f, latencyColor(
                            if (stale) -1 else n.latencyMs,
                            n.latencyAt > 0), true))
                        mrow.addView(cell)
                    }
                    if (mpair.size == 1)
                        mrow.addView(Space(this),
                            LinearLayout.LayoutParams(0, -2, 1f))
                    content.addView(mrow)
                }
                if (members.isEmpty())
                    content.addView(tv("该订阅暂无节点，点更新订阅拉取", 12f, sub))
                else if (shownMembers.isEmpty())
                    content.addView(tv(
                        "当前筛选下本组无节点，关掉「只看可用」或换地区",
                        12f, sub))
            }
        }
    }

    /** 节点区头行（用户定）：测速+按速度排行图形按钮在节点区上方，
     *  不在订阅分组上面。 */
    @Suppress("MagicNumber")
    private fun nodeAreaHeader() {
        val headRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        headRow.addView(sectionTitle("节点"),
            LinearLayout.LayoutParams(0, -2, 1f))
        fun iconBtn(kind: String, desc: String, fn: () -> Unit) =
            FrameLayout(this).apply {
                background = pressable(rounded(chipBg, 999), 999)
                layoutParams = LinearLayout.LayoutParams(dp(38), dp(38))
                    .apply { leftMargin = dp(6) }
                contentDescription = desc
                addView(IconView(kind, blue, 20),
                    FrameLayout.LayoutParams(-2, -2, Gravity.CENTER))
                setOnClickListener { fn() }
            }
        headRow.addView(iconBtn("bolt",
            if (testing) "测速中" else "测速") { batchLatency() })
        headRow.addView(iconBtn("sort", "按速度排行") {
            nodes = SpeedMath.sortByLatency(nodes).toMutableList()
            saveNodes(); render(); toast("已按速度排行（延迟低在前）")
        })
        content.addView(headRow)
    }

    /** 节点两列格子（用户定）：名字+地区/评分+延迟，选中整格灰底。 */
    @Suppress("MagicNumber", "CyclomaticComplexMethod")
    private fun nodeCell(n: NodeConfig): LinearLayout {
        val sel = n.id == selected()?.id
        val region = NodeInsights.regionOf(n)
        val status = NodeInsights.status(n)
        val unavailable = status == NodeInsights.Status.TIMEOUT ||
            status == NodeInsights.Status.UNTESTED ||
            status == NodeInsights.Status.UDP_UNTESTED
        val cell = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = pressable(
                rounded(if (sel) selectedRowBg else cardBg, 14,
                    if (sel) null else hairline), 14)
            setPadding(dp(9), dp(7), dp(9), dp(7))
            contentDescription = "节点 ${n.name}，${region.name}，" +
                NodeInsights.scoreLabel(n) + if (sel) "，已选中" else ""
            setOnClickListener { switchTo(n) }
            setOnLongClickListener { nodeMenu(n); true }
        }
        cell.addView(tv((if (sel) "✓ " else "") + n.name, 13f,
            if (unavailable && !sel) faint else ink, true).apply {
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END })
        val subText = when (status) {
            NodeInsights.Status.AVAILABLE ->
                "${region.code} ${region.name} · ${NodeInsights.scoreLabel(n)}"
            NodeInsights.Status.STALE ->
                "${region.code} ${region.name} · 延迟过期"
            else -> "${region.code} ${region.name} · ${status.label}"
        }
        cell.addView(tv(subText, 11f,
            if (status == NodeInsights.Status.AVAILABLE) blue else faint)
            .apply { maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END })
        cell.addView(tv(when {
            n.latencyMs >= 0 -> "${n.latencyMs} ms"
            status == NodeInsights.Status.TIMEOUT -> "超时"
            else -> "—"
        }, 12f, latencyColor(n.latencyMs, n.latencyAt > 0), true))
        return cell
    }

    /** 节点列表两列排布（用户定）。 */
    @Suppress("MagicNumber")
    private fun addNodeGrid(list: List<NodeConfig>) {
        list.chunked(2).forEach { pair ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL }
            pair.forEachIndexed { idx, n ->
                val cell = nodeCell(n)
                cell.layoutParams =
                    LinearLayout.LayoutParams(0, -2, 1f).apply {
                        if (idx == 0 && pair.size == 2) rightMargin = dp(6)
                        bottomMargin = dp(6) }
                row.addView(cell)
            }
            if (pair.size == 1)
                row.addView(Space(this),
                    LinearLayout.LayoutParams(0, -2, 1f))
            content.addView(row)
        }
    }
    @Suppress("MagicNumber", "MaxLineLength", "LongMethod", "CyclomaticComplexMethod")
    private fun nodesTab() {
        // 顶部只留「+ 添加配置」，字体大两个号（用户定）；
        // 节点数/闪电测速/选最快/地区筛选/全局路由都不在代理页显示
        //（全局路由主页已有）。
        content.addView(tv("＋ 添加配置", 17f, blue, true).apply {
            setPadding(dp(2), dp(6), dp(2), dp(10))
            contentDescription = "添加配置"
            setOnClickListener { addConfigDialog() }
        })
        // 订阅分组在上（原全局路由位置之上）
        subscriptionSection()
        content.addView(spacer(6))
        // 节点选择方式：直接展开竖排，不横滑（用户定）
        content.addView(sectionTitle("节点选择方式"))
        allGroups().forEach { g ->
            val sel = currentGroup().name == g.name
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(12), dp(8), dp(12), dp(8))
                background = pressable(rounded(
                    if (sel) selBg else cardBg, 16,
                    if (sel) blue else hairline), 16)
                layoutParams = LinearLayout.LayoutParams(-1, -2)
                    .apply { bottomMargin = dp(6) }
                contentDescription = "节点选择方式 ${g.name}" +
                    if (sel) "，已选中" else ""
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
            val col = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL }
            col.addView(tv((if (sel) "✓ " else "") + g.name, 14f, ink, true))
            val eff = g.resolve(nodes, selectedId, prefs.getInt("rrCounter", 0))
            col.addView(tv(g.type.label + " · " +
                (eff?.let { "→ ${it.name}" } ?: "暂无成员"), 12f, sub))
            row.addView(col, LinearLayout.LayoutParams(0, -2, 1f))
            content.addView(row)
        }
        content.addView(tv("＋ 新建组", 13f, blue, true).apply {
            setPadding(dp(2), dp(4), dp(2), dp(4))
            setOnClickListener { addGroupDialog() }
        })
        content.addView(tv("长按策略组：测成员延迟 / 删除（内置组不可删）", 11f, faint))

        // 节点区上方：测速+排序（用户定，不在订阅分组上面）
        nodeAreaHeader()
        // 分组筛选
        val groups = listOf("全部", "★ 收藏") + nodes.map { it.group }.distinct()
        if (groups.size > 2) {
            val gr = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            val scroll = HorizontalScrollView(this).apply { isHorizontalScrollBarEnabled = false; addView(gr) }
            groups.forEach { g -> gr.addView(chip(g, groupFilter == g) { groupFilter = g; render() }) }
            content.addView(scroll); content.addView(spacer(10))
        }

        val groupShown = nodes.filter { when (groupFilter) {
            "全部" -> true; "★ 收藏" -> it.favorite; else -> it.group == groupFilter } }
        val shown = NodeInsights.filter(
            groupShown, regionFilter, onlyAvailable, selected()?.id)
        if (onlyAvailable || regionFilter != "全部地区") {
            val hidden = groupShown.size - shown.size
            content.addView(tv(
                "筛选：$regionFilter" +
                    (if (onlyAvailable) " · 只看可用" else "") +
                    " · 显示 ${shown.size} 个" +
                    (if (hidden > 0) "，隐藏 $hidden 个" else "") +
                    "（选中节点始终显示）", 12f, sub))
            content.addView(spacer(8))
        }
        if (shown.isEmpty()) {
            if (nodes.isEmpty())
                content.addView(emptyCard("还没有节点", "点这里去「导入」粘贴配置、填订阅链接，或选二维码图片导入。") { tab = 3; buildRoot() })
            else
                content.addView(emptyCard("筛选下暂无节点",
                    "点这里清除地区与只看可用筛选。先批量测延迟才有可用数据。") {
                    groupFilter = "全部"; regionFilter = "全部地区"
                    onlyAvailable = false; render() })
        }
        if (regionFilter == "全部地区" && groupFilter == "全部" &&
            shown.size > 1) {
            // 分地区两列（用户定）：左右两列地区块，列内地区标题+该地区节点
            val byRegion = shown.groupBy { NodeInsights.regionOf(it) }
            val regionBlocks = NodeInsights.categories(shown)
                .map { (region, _) -> region to NodeInsights.sortByScore(
                    byRegion[region] ?: emptyList()) }
                .filter { it.second.isNotEmpty() }
            regionBlocks.chunked(2).forEach { pair ->
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.TOP }
                pair.forEachIndexed { idx, (region, members) ->
                    val col = LinearLayout(this).apply {
                        orientation = LinearLayout.VERTICAL
                        layoutParams = LinearLayout.LayoutParams(0, -2, 1f)
                            .apply { if (idx == 0 && pair.size == 2)
                                rightMargin = dp(6) } }
                    col.addView(tv("${region.code} ${region.name} · " +
                        "${members.size} 个", 13f, sub, true).apply {
                        setPadding(dp(2), dp(8), 0, dp(5)) })
                    members.forEach { n ->
                        val cell = nodeCell(n)
                        cell.layoutParams = LinearLayout.LayoutParams(-1, -2)
                            .apply { bottomMargin = dp(6) }
                        col.addView(cell)
                    }
                    row.addView(col)
                }
                if (pair.size == 1)
                    row.addView(Space(this),
                        LinearLayout.LayoutParams(0, -2, 1f))
                content.addView(row)
            }
        } else {
            addNodeGrid(shown)
        }
        content.addView(tv("长按节点：收藏 / 备注 / 分组 / 单独测延迟 / 删除", 11f, faint).apply { gravity = Gravity.CENTER })
    }

    private fun groupMenu(g: PolicyGroup) {
        val items = if (g.builtin) arrayOf("测成员延迟") else arrayOf("测成员延迟", "删除策略组")
        AlertDialog.Builder(this).setTitle(I18n.tr("${g.name}（${g.type.label}）")).setItems(items) { _, which ->
            when (which) {
                0 -> {
                    val members = g.members(nodes)
                    if (members.isEmpty()) toast("组里暂无节点")
                    else {
                        toast("正在测 ${members.size} 个成员延迟…")
                        val pool = Executors.newFixedThreadPool(8)
                        val latch = java.util.concurrent.CountDownLatch(members.size)
                        members.forEach { n -> pool.execute {
                            if (!isUdpProtocol(n)) {
                                try { n.latencyMs = pingNode(n) }
                                catch (t: Throwable) { n.latencyMs = -1 }
                                n.latencyAt = System.currentTimeMillis()
                            }
                            latch.countDown() } }
                        thread { latch.await(); pool.shutdown(); saveNodes()
                            runOnUiThread { LogStore.add("策略组 ${g.name} 测速完成"); render() } }
                    }
                }
                1 -> {
                    if (connected || connecting) {
                        toast("已连接/连接中不能删策略组，先断开"); return@setItems
                    }
                    AlertDialog.Builder(this).setTitle(I18n.tr("删除策略组？"))
                        .setMessage(I18n.tr("「${g.name}」将被删除，组内节点不受影响。"))
                        .setPositiveButton(I18n.tr("删除")) { _, _ ->
                            val gs = customGroups(); gs.removeAll { it.name == g.name }; saveGroups(gs)
                            if (prefs.getString("selectedGroup", "") == g.name)
                                prefs.edit().putString("selectedGroup", "手动选择").apply()
                            toast("已删除策略组 ${g.name}"); render()
                        }.setNegativeButton(I18n.tr("取消"), null).show()
                }
            }
        }.show()
    }
    @Suppress("CyclomaticComplexMethod", "MagicNumber")
    private fun addGroupDialog() {
        if (nodes.isEmpty()) { toast("先导入节点再建组"); return }
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(10), dp(20), 0) }
        val nameInput = EditText(this).apply { hint = "组名，如 日本优选"; textSize = 14f; surgeFont(400, 14f) }
        val typeSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item,
                GroupType.values().map { "${it.label}（${it.desc}）" }) }
        layout.addView(tv("组名", 13f, sub)); layout.addView(nameInput)
        layout.addView(tv("类型", 13f, sub)); layout.addView(typeSpinner)
        AlertDialog.Builder(this).setTitle(I18n.tr("新建策略组")).setView(layout)
            .setPositiveButton(I18n.tr("下一步选成员")) { _, _ ->
                val name = nameInput.text.toString().trim()
                if (name.isEmpty() || name.contains("|") || name.contains(",")) { toast("组名不能为空且不能含 | 或逗号"); return@setPositiveButton }
                if (name.length > 64) { toast("组名太长（最多 64 字）"); return@setPositiveButton }
                if (name.any { it.code < 0x20 }) { toast("组名不能含控制字符"); return@setPositiveButton }
                if (allGroups().any { it.name == name }) { toast("已有同名策略组"); return@setPositiveButton }
                val type = GroupType.values()[typeSpinner.selectedItemPosition]
                val nameCounts = nodes.groupingBy { it.name }.eachCount()
                val names = nodes.map {
                    if ((nameCounts[it.name] ?: 0) > 1) "${it.name}（${it.endpoint}）"
                    else it.name
                }.toTypedArray()
                val checked = BooleanArray(nodes.size) { true }
                AlertDialog.Builder(this).setTitle(I18n.tr("选择成员（$name）"))
                    .setMultiChoiceItems(names, checked) { _, i, c -> checked[i] = c }
                    .setPositiveButton(I18n.tr("创建")) { _, _ ->
                        val members = nodes.filterIndexed { i, _ -> checked[i] }
                            .map {
                                if ((nameCounts[it.name] ?: 0) > 1)
                                    "${it.name}@${it.endpoint}" else it.name
                            }
                        if (members.isEmpty()) { toast("至少选一个成员"); return@setPositiveButton }
                        val gs = customGroups(); gs.add(PolicyGroup(name, type, members)); saveGroups(gs)
                        prefs.edit().putString("selectedGroup", name).apply()
                        LogStore.add("新建策略组 $name"); toast("策略组 $name 已创建"); render()
                    }.setNegativeButton(I18n.tr("取消"), null).show()
            }.setNegativeButton(I18n.tr("取消"), null).show()
    }
    @Suppress("CyclomaticComplexMethod")
private fun nodeMenu(n: NodeConfig) {
        val items = arrayOf(
            if (n.favorite) "取消收藏" else "收藏节点", "编辑备注", "设置分组", "单独测延迟",
            "复制分享链接", "删除节点")
        AlertDialog.Builder(this).setTitle(n.name).setItems(items) { _, which ->
            when (which) {
                0 -> { n.favorite = !n.favorite; saveNodes(); render() }
                1 -> textDialog("节点备注", n.remark) { n.remark = it; saveNodes(); render() }
                2 -> textDialog("节点分组", n.group) { if (it.isNotBlank()) { n.group = it; saveNodes(); render() } }
                3 -> if (isUdpProtocol(n))
                    toast("UDP 协议测不了 TCP 延迟，连接成功后自动回填")
                else thread {
                    n.latencyMs = pingNode(n); n.latencyAt = System.currentTimeMillis()
                    saveNodes()
                    runOnUiThread { render() }
                }
                4 -> {
                    val link = n.exportText()
                    val cm = getSystemService(ClipboardManager::class.java)
                    cm?.setPrimaryClip(sensitiveClip("nexa-node", link))
                    toast("已复制分享链接（含节点凭据，别发公开群）")
                }
                5 -> when {
                    connected || connecting -> toast("已连接/连接中不能删除节点，先断开")
                    testing || speedTesting -> toast("测速中不能删除，测完再删")
                    else -> AlertDialog.Builder(this).setTitle(I18n.tr("删除节点？"))
                        .setMessage(I18n.tr("「${n.name}」（${n.endpoint}）将被删除。"))
                        .setPositiveButton(I18n.tr("删除")) { _, _ ->
                            nodes.remove(n)
                            if (selectedId == n.id) selectedId = nodes.firstOrNull()?.id
                            saveNodes(); LogStore.add("删除节点 ${n.name}"); render() }
                        .setNegativeButton(I18n.tr("取消"), null).show() }
            }
        }.show()
    }
    private fun textDialog(title: String, initial: String,
                           noSuggest: Boolean = false, onOk: (String) -> Unit) {
        val et = EditText(this).apply { setText(initial); setSelection(text.length); textSize = 14f; surgeFont(400, 14f)
            if (noSuggest) inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS }
        AlertDialog.Builder(this).setTitle(title).setView(et)
            .setPositiveButton(I18n.tr("确定")) { _, _ -> onOk(et.text.toString().trim()) }
            .setNegativeButton(I18n.tr("取消"), null).show()
    }

    private fun latencyMethod(): String =
        prefs.getString("latencyMethod", "tcp") ?: "tcp"
    private fun latencyUrl(): String =
        (prefs.getString("latencyUrl", "") ?: "")
            .ifBlank { "https://www.gstatic.com/generate_204" }
    private fun pingNode(n: NodeConfig): Long = when (latencyMethod()) {
        "icmp" -> pingIcmp(n.endpoint)
        "connect" -> pingConnect(n)
        // UDP 协议 TCP connect 测不准/永远超时，明确跳过靠连接回填
        else -> if (n.protocol in listOf("wireguard", "hysteria2", "tuic")) -1
            else ping(n.endpoint)
    }
    /** ICMP：ping 节点主机（UDP 节点也能测）。 */
    private fun pingIcmp(endpoint: String): Long {
        val hp = ConfigParser.endpointHostPort(endpoint) ?: return -1
        val start = System.currentTimeMillis()
        return try {
            val addr = java.net.InetAddress.getByName(hp.first)
            if (addr.isReachable(2500)) System.currentTimeMillis() - start
            else -1
        } catch (e: Exception) { -1 }
    }
    /**
     * CONNECT：通过代理服务器测试 URL 请求（照截图语义）。
     * 只有当前连接节点能经本地代理入口真测；未连接/非当前节点
     * 降级 TCP 连通延迟（日志明示，不冒充 CONNECT 结果）。
     */
    @Suppress("ReturnCount", "MagicNumber")
    private fun pingConnect(n: NodeConfig): Long {
        if (!connected || mixedPassword.isEmpty() || n.id != connectedNodeId) {
            return if (n.protocol in listOf("wireguard", "hysteria2", "tuic"))
                pingIcmp(n.endpoint) else ping(n.endpoint)
        }
        val uri = runCatching { java.net.URI(latencyUrl()) }.getOrNull()
            ?: return -1
        val host = uri.host ?: return -1
        val port = if (uri.port > 0) uri.port
            else if (uri.scheme == "http") 80 else 443
        val path = (uri.rawPath?.ifBlank { "/" } ?: "/") +
            (uri.rawQuery?.let { "?$it" } ?: "")
        val start = System.currentTimeMillis()
        return runCatching {
            Socks5.connect("127.0.0.1", SingBoxConfig.MIXED_PORT,
                mixedUser, mixedPassword, host, port, 6000).use { socket ->
                val (code, _, _) = Socks5.httpGet(socket, host, port, path,
                    uri.scheme != "http", 6000)
                if (code in 200..399) System.currentTimeMillis() - start
                else -1L
            }
        }.getOrDefault(-1L)
    }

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
        testing = true; render(); toast("正在批量测延迟…（${latencyMethod().uppercase()}）")
        val snapshot = (target ?: nodes).toList()
        val pool = Executors.newFixedThreadPool(8)
        val latch = java.util.concurrent.CountDownLatch(snapshot.size)
        val results = java.util.concurrent.ConcurrentHashMap<String, Long>()
        snapshot.forEach { n -> pool.execute {
            if (!isUdpProtocol(n) || latencyMethod() != "tcp") {
                val ms = try { pingNode(n) } catch (t: Throwable) { -1L }
                results[n.id] = ms
            }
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
    // ---------- 配置：出站模式 + DNS（Surge式） ----------
    @Suppress("MagicNumber", "CyclomaticComplexMethod")
    private fun outboundCard() {
        val c = whiteCard()
        c.addView(tv("出站模式", 15f, blue, true))
        c.addView(spacer(4))
        listOf(ProxyMode.RULE to "智能分流", ProxyMode.GLOBAL to "全局代理", ProxyMode.DIRECT to "全部直连").forEach { (m, label) ->
            val sel = mode() == m
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(12), dp(9), dp(12), dp(9))
                background = pressable(rounded(if (sel) selBg else Color.TRANSPARENT, 14), 14)
                layoutParams = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(4) }
                setOnClickListener { if (sel) toast("当前就是${label}") else setMode(m) }
            }
            if (sel) row.addView(IconView("check", blue, 20).apply {
                layoutParams = LinearLayout.LayoutParams(dp(36), dp(24)) })
            else row.addView(Space(this).apply { layoutParams = LinearLayout.LayoutParams(dp(36), dp(24)) })
            val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            col.addView(tv(label, 15f, ink, true))
            if (sel) col.addView(tv(when (m) {
                ProxyMode.RULE -> "国内直连，其他代理。"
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
        // 配置页 DNS 点开展开、缩小（用户定），默认收起只显示当前 DNS
        settingsGroup("cfgDns", "DNS", "当前：${dnsLabel()} · 点开展开") {
        val c = whiteCard()
        c.setPadding(dp(12), dp(10), dp(12), dp(10))
        c.minimumHeight = dp(56)
        (c.layoutParams as? LinearLayout.LayoutParams)?.bottomMargin = dp(6)
        c.addView(tv("选择 DNS 服务器、添加加密 DNS，并在本地映射主机名。", 12f, sub))
        c.addView(spacer(4))
        c.addView(tv("当前：${dnsLabel()}", 14f, ink))
        val doh = prefs.getString("doh", "") ?: ""
        val dot = prefs.getString("dot", "") ?: ""
        if (doh.isNotBlank()) c.addView(tv("加密DNS ${if (doh.startsWith("quic://")) "DoQ" else "DoH"}：$doh", 13f, sub))
        if (dot.isNotBlank()) c.addView(tv("加密DNS DoT：$dot", 13f, sub))
        val hosts = hostMappings()
        c.addView(tv("本地映射 ${hosts.size} 条 · 分流DNS ${if (prefs.getBoolean("dnsSplit", true)) "开" else "关"}", 13f, sub))
        c.addView(tv("引导解析：只解析节点域名与加密DNS主机名；国内DNS走加密DoH引导，" +
            "国外普通DNS为明文UDP引导（业务域名经代理加密查）。" +
            "DoH/DoT可填IP字面量如 https://1.1.1.1/dns-query、[2606:4700:4700::1111]:853。",
            12f, sub))
        val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.END }
        btnRow.addView(chip("DNS 设置") { tab = 8; buildRoot() })
        btnRow.addView(chip("本地 DNS 映射") { hostsDialog() })
        c.addView(btnRow)
        content.addView(c)
        }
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
        AlertDialog.Builder(this).setTitle(I18n.tr("本地 DNS 映射（hosts）"))
            .setItems(items) { _, which ->
                if (which == hosts.size + 1) {
                    val preset = listOf("*.weixin.com" to "119.29.29.29",
                        "*.testflight.apple.com" to "8.8.4.4")
                    var added = 0
                    preset.forEach { pr -> if (hosts.none { it.first == pr.first }) { hosts.add(pr); added++ } }
                    prefs.edit().putString("hosts",
                        hosts.joinToString("\n") { "${it.first}=${it.second}" }).apply()
                    toast(if (added > 0) "已添加预置示例（$added 条）" else "预置示例已存在"); render()
                } else if (which == hosts.size + 2) {
                    hosts.sortBy { it.first }
                    prefs.edit().putString("hosts",
                        hosts.joinToString("\n") { "${it.first}=${it.second}" }).apply()
                    toast("已按域名排序"); render()
                } else if (which == hosts.size) {
                    val et = EditText(this).apply { hint = "域名=IP，如 router.local=192.168.1.1"
                        textSize = 14f; surgeFont(400, 14f)
                        inputType = InputType.TYPE_CLASS_TEXT or
                            InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS }
                    AlertDialog.Builder(this).setTitle(I18n.tr("添加映射")).setView(et)
                        .setPositiveButton(I18n.tr("添加")) { _, _ ->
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
                        }.setNegativeButton(I18n.tr("取消"), null).show()
                } else {
                    val target = hosts[which]
                    AlertDialog.Builder(this).setTitle(I18n.tr("删除映射？"))
                        .setMessage(I18n.tr("${target.first} → ${target.second}"))
                        .setPositiveButton(I18n.tr("删除")) { _, _ ->
                            hosts.remove(target)
                            prefs.edit().putString("hosts", hosts.joinToString("\n") { "${it.first}=${it.second}" }).apply()
                            toast("已删除映射 ${target.first}"); render() }
                        .setNegativeButton(I18n.tr("取消"), null).show()
                }
            }
            .setMessage(I18n.tr("sing-box核心真生效；WireGuard协议不支持hosts映射。"))
            .setNegativeButton(I18n.tr("关闭"), null).show()
    }

    // ---------- 规则 ----------
    private fun rulesTab() {
        // 配置页最上面功能区（用户定）：字体缩小、不要背景（无卡无色块）
        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(2), dp(2), dp(2), dp(8))
            layoutParams = LinearLayout.LayoutParams(-1, -2)
                .apply { bottomMargin = dp(2) }
        }
        hero.addView(tv("配置", 11f, blue, true))
        hero.addView(tv("出站、DNS 与规则", 17f, ink, true))
        hero.addView(tv("规则模式下生效；全局/直连模式不看规则", 11f, sub))
        hero.addView(tv("当前：${mode().label} · 规则写在 App 里，不用下载 · " +
            "内置包 ${BuiltinRulePacks.packs.size} 个", 11f, sub))
        content.addView(hero)
        // 出站模式在内置规则包上面（用户定）
        outboundCard()
        // 内置规则包（YueLink 式分类开关）：中国直连/AI/流媒体/社交/广告
        content.addView(sectionTitle("内置规则包"))
        BuiltinRulePacks.packs.forEachIndexed { i, pack ->
            val on = when {
                pack.locked -> true
                pack.key == "ads" -> prefs.getBoolean("adBlock", false)
                else -> pack.key in enabledRulePacks()
            }
            val countText = if (pack.key == "china")
                "内置规则集" else "${pack.count} 条域名"
            if (pack.locked) {
                content.addView(navRow(pack.title, "house", i,
                    "${pack.desc} · $countText · 常开") {
                    toast("中国直连在规则模式下常开；全局模式全部走代理")
                })
            } else {
                content.addView(switchRow(pack.title,
                    when (pack.key) {
                        "ai" -> "bolt"; "streaming" -> "wifi"
                        "social" -> "globe"; else -> "shield"
                    }, i, "${pack.desc} · $countText", on) { v ->
                    if (pack.key == "ads")
                        prefs.edit().putBoolean("adBlock", v).apply()
                    else setRulePack(pack.key, v)
                    LogStore.add("内置规则包 ${pack.title} " +
                        if (v) "开" else "关")
                    if (connected) toast("重连后生效")
                    render()
                })
            }
        }
        dnsCard()

    }
    // ---------- 导入 ----------
    /** 订阅 URL 校验：scheme 大小写归一、必须有 host、无空白（Q-20） */
    @Suppress("ReturnCount", "MagicNumber")
    private fun normalizeSubUrl(raw: String): String? {
        val v = raw.trim()
        if (v.any { it.isWhitespace() || it.code < 0x20 }) return null
        val uri = runCatching { java.net.URI(v) }.getOrNull() ?: return null
        val scheme = uri.scheme?.lowercase() ?: return null
        if (scheme !in listOf("http", "https")) return null
        val host = uri.host
        if (host.isNullOrBlank() && !v.substringAfter("://", "").substringBefore("/")
                .substringBefore("?").contains(".")) return null
        return scheme + v.substring(v.indexOf(':'))
    }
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
    /** ＋添加配置：进去选粘贴 / 二维码 / 文件 / 订阅链接导入（YueLink 式）。 */
    @Suppress("MagicNumber")
    private fun addConfigDialog() {
        openDetail("添加配置") {
            content.addView(navRow("粘贴导入", "list", 0,
                "节点链接 / 配置文本") { pasteImportDialog() })
            content.addView(navRow("二维码图片导入", "compass", 1,
                "从相册选二维码图片") {
                val intent = Intent(Intent.ACTION_GET_CONTENT)
                    .apply { type = "image/*" }
                runCatching { startActivityForResult(intent, 1002) }
                    .onFailure { toast("打不开图片选择器") }
            })
            content.addView(navRow("文件导入", "download", 2,
                ".txt / .yaml / .conf") {
                val intent = Intent(Intent.ACTION_GET_CONTENT).apply {
                    type = "*/*"
                    putExtra(Intent.EXTRA_MIME_TYPES, arrayOf(
                        "text/plain", "text/yaml", "application/yaml",
                        "application/octet-stream", "*/*"))
                }
                runCatching { startActivityForResult(intent, 1004) }
                    .onFailure { toast("打不开文件选择器") }
            })
            content.addView(navRow("订阅链接导入", "globe", 3,
                "填订阅链接拉取节点") {
                tab = 3; buildRoot()
                toast("在订阅链接框里填链接，点保存并导入")
            })
        }
    }

    private fun pasteImportDialog() {
        openDetail("粘贴导入") {
            val et = EditText(this).apply {
                hint = "粘贴 vless:// 等节点链接、WireGuard / Clash / Surge 配置"
                textSize = 14f; surgeFont(400, 14f)
                minLines = 6; gravity = Gravity.TOP
                inputType = InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                    InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                layoutParams = LinearLayout.LayoutParams(-1, -2)
                    .apply { bottomMargin = dp(8) }
            }
            content.addView(et)
            content.addView(pillButton("导入") {
                importText(et.text.toString(), "粘贴导入") })
            content.addView(pillButton("从剪贴板粘贴", primary = false) {
                val cm = getSystemService(ClipboardManager::class.java)
                val text = cm?.primaryClip?.takeIf { it.itemCount > 0 }
                    ?.getItemAt(0)?.coerceToText(this)?.toString()?.trim() ?: ""
                if (text.isBlank()) toast("剪贴板是空的")
                else importText(text, "剪贴板导入")
            })
        }
    }

    /** 粘贴/文件文本统一导入：订阅链接走订阅，配置文本离线解析。 */
    private fun importText(rawText: String, source: String) {
        val singleLine = rawText.trim()
        val asSubUrl = if (!singleLine.contains("\n") &&
            !singleLine.substringAfter("://", "").substringBefore("/")
                .contains("@"))
            normalizeSubUrl(singleLine) else null
        if (asSubUrl != null) {
            val urls = (subUrls() + asSubUrl).distinct()
            prefs.edit().putString("subUrls", urls.joinToString("\n"))
                .putString("subUrl", urls.first()).apply()
            draftSubUrl = urls.joinToString("\n")
            updateSubscription(manual = true)
            return
        }
        toast("正在解析…")
        thread {
            val (list, groups) = ConfigParser.parseAll(rawText)
            val surge = if (list.isNotEmpty()) null else SurgeConfig.parse(rawText)
            runOnUiThread {
                when {
                    list.isNotEmpty() ->
                        importWithConfirm(rawText, list, groups, source)
                    surge != null && surge.nodes.isNotEmpty() ->
                        importWithConfirm(rawText, surge.nodes, surge.groups,
                            source, surgeRules = surge.rules)
                    else -> toast("没识别到有效配置：节点链接或 WireGuard/Clash/Surge 配置")
                }
            }
        }
    }

    @Suppress("LongMethod", "CyclomaticComplexMethod", "ComplexCondition")
private fun importTab() {
        val hero = gradCard(3)
        hero.addView(rowOf(
            LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
                addView(tv("导入节点", 13f, blue, true))
                addView(tv("把你的节点加进来", 24f, ink, true))
                addView(tv("WireGuard / VLESS / VMess / Trojan / SS / Hysteria2 / " +
                    "TUIC / AnyTLS / ShadowTLS / XHTTP / SOCKS / HTTP / Clash订阅都行", 14f, sub))
                if (!isArm64()) addView(tv("本机架构无核心：只有 WireGuard 能连，其余协议不可用", 12f, red))
            }.apply { layoutParams = LinearLayout.LayoutParams(0, -2, 1f) },
            iconBadge("download", 3, 64)))
        content.addView(hero)
        content.addView(pillButton("＋ 添加配置（粘贴 / 二维码 / 文件）") {
            addConfigDialog()
        })

        val cfgInput = input("[Interface]\nPrivateKey = …\n[Peer]\nEndpoint = …", true).apply { setText(draftConfig); watch { draftConfig = it } }
        content.addView(cfgInput)
        content.addView(pillButton("导入粘贴的配置") {
            val rawText = cfgInput.text.toString()
            // 粘贴框里填的是订阅链接（无 @ 的 http/https 单行）时自动走订阅导入，
            // 不再报“没识别到有效配置”（悦通 avatar 伪装订阅链接就是这种）
            val singleLine = rawText.trim()
            val asSubUrl = if (!singleLine.contains("\n") &&
                !singleLine.substringAfter("://", "").substringBefore("/").contains("@"))
                normalizeSubUrl(singleLine) else null
            if (asSubUrl != null) {
                val urls = (subUrls() + asSubUrl).distinct()
                prefs.edit().putString("subUrls", urls.joinToString("\n"))
                    .putString("subUrl", urls.first()).apply()
                draftSubUrl = urls.joinToString("\n")
                updateSubscription(manual = true)
                return@pillButton
            }
            toast("正在解析…")
            thread {
                val (list, groups) = ConfigParser.parseAll(rawText)
                val surge = if (list.isNotEmpty()) null else SurgeConfig.parse(rawText)
                runOnUiThread {
                    when {
                        list.isNotEmpty() ->
                            importWithConfirm(rawText, list, groups, "粘贴导入")
                        surge != null && surge.nodes.isNotEmpty() ->
                            importWithConfirm(rawText, surge.nodes, surge.groups,
                                "粘贴导入", surgeRules = surge.rules)
                        else -> toast("没识别到有效配置：WireGuard配置或 vless:// 等节点链接")
                    }
                }
            }
        })
        val urlInput = input("订阅链接 https://…（多条每行一条）", true).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI or
                InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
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
            val normalizedUrls = urls.map { normalizeSubUrl(it) }
            val badIdx = normalizedUrls.indexOfFirst { it == null }
            if (urls.isEmpty() || badIdx >= 0) {
                toast(if (urls.isEmpty()) "先填订阅链接"
                    else "第 ${badIdx + 1} 条订阅链接不对：要 http:// 或 https:// 开头且带域名")
                return@pillButton
            }
            val okUrls = normalizedUrls.filterNotNull()
            prefs.edit().putString("subUrls", okUrls.joinToString("\n"))
                .putString("subUrl", okUrls.first()).apply()
            updateSubscription(manual = true)
        })
        content.addView(pillButton("从剪贴板导入", primary = false) {
            val cm = getSystemService(ClipboardManager::class.java)
            val text = cm?.primaryClip?.takeIf { it.itemCount > 0 }
                ?.getItemAt(0)?.coerceToText(this)?.toString()?.trim() ?: ""
            if (text.isBlank()) {
                toast("剪贴板是空的：先复制节点链接/配置再点这里"); return@pillButton
            }
            thread {
                val (list, groups) = ConfigParser.parseAll(text)
                val surge = if (list.isNotEmpty()) null else SurgeConfig.parse(text)
                runOnUiThread {
                    when {
                        list.isNotEmpty() ->
                            importWithConfirm(text, list, groups, "剪贴板导入")
                        surge != null && surge.nodes.isNotEmpty() ->
                            importWithConfirm(text, surge.nodes, surge.groups,
                                "剪贴板导入", surgeRules = surge.rules)
                        V41.classifyClipboard(text) == V41.ClipKind.SUB_URL -> {
                            val url = text.lines().first().trim()
                            AlertDialog.Builder(this@MainActivity)
                                .setTitle(I18n.tr("导入订阅？"))
                                .setMessage("剪贴板里是订阅链接：${V41.maskUrl(url)}\n" +
                                    "导入会保存并联网拉取节点；没网时请复制节点链接/配置本身。")
                                .setPositiveButton(I18n.tr("导入")) { _, _ ->
                                    val urls = (subUrls() + url).distinct()
                                    prefs.edit().putString("subUrls", urls.joinToString("\n"))
                                        .putString("subUrl", urls.first()).apply()
                                    updateSubscription(manual = true)
                                }.setNegativeButton(I18n.tr("取消"), null).show()
                        }
                        else -> toast("剪贴板里没识别到节点链接/WireGuard/Clash/Surge配置")
                    }
                }
            }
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
            if (parsed.errors.isNotEmpty() && parsed.nodes.isEmpty() &&
                parsed.rules.isEmpty() && parsed.groups.isEmpty())
                toast("语法错误（${parsed.errors.size} 处）：" + parsed.errors.first())
            else {
                if (parsed.errors.isNotEmpty())
                    toast("部分行有误（${parsed.errors.size} 处）：" + parsed.errors.first())
                if (parsed.warnings.isNotEmpty())
                    toast(parsed.warnings.first() +
                        if (parsed.warnings.size > 1) "（等 ${parsed.warnings.size} 处）" else "")
                importWithConfirm(rawText, parsed.nodes, parsed.groups, "Surge文本导入",
                    surgeRules = parsed.rules)
            }
        })
        content.addView(pillButton("导出当前配置为Surge文本（复制）", primary = false) {
            val result = SurgeConfig.exportWithReport(nodes, allGroups(), customRules())
            val cm = getSystemService(ClipboardManager::class.java)
            cm?.setPrimaryClip(sensitiveClip("qingfeng-surge", result.text))
            toast("已复制Surge配置文本（${result.text.length}字，含节点凭据别发给别人）" +
                if (result.skipped > 0)
                    "；${result.skipped} 个节点/规则未导出（文本内注释明示）" else "")
        })
        content.addView(pillButton("重命名当前配置", primary = false) {
            val input = input("配置名称").apply { setText(cfgName) }
            AlertDialog.Builder(this).setTitle(I18n.tr("重命名配置")).setView(input)
                .setPositiveButton(I18n.tr("保存")) { _, _ ->
                    prefs.edit().putString("configName",
                        input.text.toString().ifBlank { "默认配置" }).apply(); render()
                }.setNegativeButton(I18n.tr("取消"), null).show()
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
            val unexported = text.lines().count { it.startsWith("# 未导出") }
            toast("已复制 ${nodes.size - unexported} 个节点" +
                (if (unexported > 0) "（$unexported 个不支持协议未导出，文本内注释明示）" else "") +
                "（备份含节点+规则+策略组，不含DNS/订阅链接/设置；内含私钥别发给别人）")
        })
        content.addView(tv("配置只保存在本机，不上传。导出备份含私钥，请妥善保管。", 11f, faint).apply { gravity = Gravity.CENTER })
    }
    /**
     * 导入覆盖确认：备份头规则/组、Clash rules 会覆盖现有规则/组时
     * 先弹确认明示条数/不支持条数，取消则只导入节点不动规则。
     */
    @Suppress("CyclomaticComplexMethod", "LongParameterList", "LongMethod", "ComplexCondition")
private fun importWithConfirm(rawText: String, list: List<NodeConfig>,
                                  groups: List<PolicyGroup>, source: String,
                                  navigate: Boolean = true,
                                  nodeSource: String? = null,
                                  surgeRules: List<ProxyRule> = emptyList(),
                                  onDone: (() -> Unit)? = null) {
        val (metaRules, metaGroups) = ConfigParser.parseBackupMeta(rawText)
        val clashRules = ClashRuleImport.parse(rawText,
            (allGroups().map { it.name } + groups.map { it.name }).toSet())
        val importRules = when {
            surgeRules.isNotEmpty() -> surgeRules
            metaRules.isNotEmpty() -> metaRules
            clashRules.rules.isNotEmpty() -> clashRules.rules
            else -> emptyList()
        }
        val rulesDiffer = importRules.isNotEmpty() &&
            importRules.map { it.serialize() } !=
            customRules().map { it.serialize() }
        val groupsOverwrite = (metaGroups + groups).any { g ->
            customGroups().any { it.name == g.name } }
        // Surge 无节点但有规则/组：也要走确认，不能静默覆盖（Q-04）
        val surgeMetaOnly = surgeRules.isNotEmpty() || groups.isNotEmpty()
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
            if (source == "Surge文本导入" && applyMeta) {
                val hist = (prefs.getString("configHistory", "") ?: "").lines()
                    .filter { it.isNotBlank() }.toMutableList()
                hist.add(SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()).format(Date()) +
                    " 导入Surge配置 ${list.size}节点")
                prefs.edit().putString("configHistory",
                    hist.takeLast(20).joinToString("\n")).apply()
                if (list.isEmpty()) toast("无节点，已覆盖规则/组")
            }
            // 只导入节点时不合并组（Q-04 清单外项）；覆盖时组走合并同名
            addNodes(list, source, navigate = navigate,
                groups = if (applyMeta) groups else emptyList(),
                nodeSource = nodeSource)
            onDone?.invoke()
        }
        if (!rulesDiffer && !groupsOverwrite && clashRules.total == 0 &&
            !(list.isEmpty() && surgeMetaOnly && (importRules.isNotEmpty() || groupsOverwrite))) {
            doImport(applyMeta = true); return
        }
        if (connected || connecting) {
            toast("已连接/连接中：只导入节点，规则/策略组覆盖已跳过，断开后重新导入可覆盖")
            doImport(applyMeta = false); return
        }
        val msg = buildString {
            if (list.isEmpty()) append("本次无节点；")
            if (importRules.isNotEmpty())
                append("规则 ${importRules.size} 条将覆盖现有 ${customRules().size} 条")
            if (clashRules.unsupported > 0)
                append("；Clash 不支持规则 ${clashRules.unsupported} 条跳过")
            if (clashRules.matchTarget.isNotBlank())
                append("；MATCH→${clashRules.matchTarget}")
            if (groupsOverwrite) append("；同名策略组将被覆盖")
            append("。DOMAIN 精确域名按后缀近似。")
        }
        AlertDialog.Builder(this).setTitle(I18n.tr("导入会覆盖规则/策略组"))
            .setMessage(msg)
            .setPositiveButton(I18n.tr("覆盖并导入")) { _, _ -> doImport(true) }
            .setNegativeButton(I18n.tr("只导入节点")) { _, _ -> doImport(false) }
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
        val httpUrls = urls.filter { it.lowercase().startsWith("http://") }
        if (httpUrls.isNotEmpty() && manual) {
            AlertDialog.Builder(this).setTitle(I18n.tr("明文 HTTP 订阅"))
                .setMessage(I18n.tr("有 ${httpUrls.size} 条订阅是明文 HTTP，节点可能被中间人替换。仍要拉取吗？"))
                .setPositiveButton(I18n.tr("仍要拉取")) { _, _ -> updateSubsSequential(urls, manual) }
                .setNegativeButton(I18n.tr("取消"), null).show()
            return
        }
        if (httpUrls.isNotEmpty()) {
            LogStore.add("自动更新跳过明文HTTP订阅 ${httpUrls.size} 条")
            val https = urls.filter { it.lowercase().startsWith("https://") }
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
              // 伪装订阅（avatar等）按UA返回：非Clash UA给图片/空，解析不出就换Clash UA重试
              var parsed: Pair<List<NodeConfig>, List<PolicyGroup>>? = null
              var body = ""
              for (ua in listOf(AppVersion.UA, "clash-verge/2.0", "ClashForAndroid/2.5.12")) {
                val conn = URL(url).openConnection() as HttpURLConnection
                body = try {
                    conn.connectTimeout = 10000; conn.readTimeout = 20000
                    conn.setRequestProperty("User-Agent", ua)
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
                parsed = ConfigParser.parseAll(body)
                if (parsed.first.isNotEmpty()) break
              }
                val (list, groups) = parsed!!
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
                    if (manual) toast(V41.subErrorHuman(e.message))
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
        if (shown.isEmpty()) content.addView(emptyCard("暂无事件", "连接/切换/订阅更新后这里显示。"))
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
            content.addView(emptyCard("暂无统计", "连接使用后这里按流量降序显示。"))
        }
        rows.forEach { r ->
            val c = whiteCard()
            c.addView(tv(r.key, 16f, ink, true))
            c.addView(tv("${r.requests} 次 · 总 ${fmt(r.total)} · ↓ ${fmt(r.down)} · ↑ ${fmt(r.up)}",
                14f, sub))
            content.addView(c)
        }
    }
    /** 功能点开进下一界面（用户定，不弹窗）：通用详情页。 */
    @Suppress("MagicNumber")
    private fun openDetail(title: String, builder: () -> Unit) {
        if (tab != 9) detailBackTab = tab
        detailTitle = title; detailBuilder = builder
        tab = 9; buildRoot()
    }
    @Suppress("MagicNumber")
    private fun detailTab() {
        content.addView(tv("‹ 返回", 14f, blue, true).apply {
            setPadding(0, 0, 0, dp(8))
            setOnClickListener { tab = detailBackTab; buildRoot() } })
        content.addView(tv(detailTitle, 19f, ink, true))
        content.addView(spacer(8))
        detailBuilder?.invoke()
    }
    /** 详情页单选行（统一尺寸）。 */
    @Suppress("MagicNumber")
    private fun choiceRow(label: String, sel: Boolean, onClick: () -> Unit) {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(52)
            setPadding(dp(12), dp(9), dp(12), dp(9))
            background = pressable(rounded(
                if (sel) selectedRowBg else cardBg, 14,
                if (sel) null else hairline), 14)
            layoutParams = LinearLayout.LayoutParams(-1, -2)
                .apply { bottomMargin = dp(5) }
            setOnClickListener { onClick() }
        }
        row.addView(tv(label, 14f, ink, sel),
            LinearLayout.LayoutParams(0, -2, 1f))
        if (sel) row.addView(tv("✓", 14f, blue, true))
        content.addView(row)
    }
    private fun detailText(text: String) {
        val c = whiteCard()
        c.addView(tv(text, 13f, sub))
        content.addView(c)
    }
    /** 我的页分组：小字小间距，点开展开、不平铺（用户定）。 */
    @Suppress("MagicNumber")
    private fun settingsGroup(key: String, title: String, desc: String, block: () -> Unit) {
        val open = key in expandedSettings
        val head = whiteCard()
        head.orientation = LinearLayout.HORIZONTAL
        head.gravity = Gravity.CENTER_VERTICAL
        head.setPadding(dp(12), dp(10), dp(12), dp(10))
        head.minimumHeight = dp(58)
        (head.layoutParams as? LinearLayout.LayoutParams)?.bottomMargin = dp(6)
        head.contentDescription = I18n.tr(title)
        head.addView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, -2, 1f)
            addView(tv(title, 14f, ink, true))
            addView(tv(desc, 12f, sub))
        })
        head.addView(tv(if (open) "▾" else "›", 16f, faint, true))
        head.setOnClickListener {
            if (open) expandedSettings.remove(key) else expandedSettings.add(key)
            render()
        }
        content.addView(head)
        if (open) {
            val outer = content
            val box = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(6), 0, 0, dp(2))
            }
            content = box
            try { block() } finally { content = outer }
            outer.addView(box)
        }
    }
@Suppress("LongMethod", "CyclomaticComplexMethod")
    private fun settingsTab() {
        // 我的最顶上区域不用白色背景（用户定）：透明无卡
        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(2), dp(2), dp(2), dp(10))
            layoutParams = LinearLayout.LayoutParams(-1, -2)
                .apply { bottomMargin = dp(2) }
        }
        hero.addView(rowOf(
            LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
                addView(tv("我的", 19f, ink, true))
                addView(tv("订阅、诊断、连接、DNS、规则", 12f, sub))
            }.apply { layoutParams = LinearLayout.LayoutParams(0, -2, 1f) },
            iconBadge(if (dark) "moon" else "sun", 4, 44)))
        content.addView(hero)
        val excluded = prefs.getStringSet("excludedApps", emptySet()) ?: emptySet()
        val included = prefs.getStringSet("includedApps", emptySet()) ?: emptySet()
        val perAppMode = prefs.getString("perAppMode", "exclude")
        settingsGroup("subs", "订阅管理",
            "${subUrls().size} 条订阅 · 更新 / 自动更新 / 添加删除") {
        if (subUrls().isEmpty())
            content.addView(navRow("暂无订阅", "plus", 1,
                "点此添加订阅链接") { addConfigDialog() })
        subUrls().forEachIndexed { i, url ->
            val sid = subSourceId(url)
            val members = nodes.count { it.source == sid ||
                (i == 0 && (it.source == "subscription" ||
                    (it.source.isEmpty() && it.group == "订阅"))) }
            val host = runCatching { java.net.URI(url).host ?: url }
                .getOrDefault(url)
            val info = SubUserinfo.parse(
                prefs.getString("subUserinfo_$sid", null)
                    ?: if (i == 0) prefs.getString("subUserinfo", null) else null)
            content.addView(navRow("订阅${i + 1} · $host", "globe", i,
                "$members 个节点" + (info?.let { " · ${it.label()}" } ?: "")) {
                AlertDialog.Builder(this)
                    .setTitle("订阅${i + 1} · $host")
                    .setItems(arrayOf("更新此订阅", "复制订阅链接",
                        "删除订阅（连同它的节点）")) { _, w ->
                        when (w) {
                            0 -> if (connected || connecting)
                                toast("已连接/连接中不能更新订阅，先断开")
                                else if (subUpdating) toast("正在拉取订阅，稍等一下")
                                else updateSubsSequential(listOf(url), true)
                            1 -> {
                                val cm = getSystemService(ClipboardManager::class.java)
                                cm?.setPrimaryClip(sensitiveClip("订阅链接", url))
                                toast("订阅链接已复制（别发给别人）")
                            }
                            else -> AlertDialog.Builder(this)
                                .setTitle(I18n.tr("删除订阅？"))
                                .setMessage("订阅${i + 1} · $host 和它的 $members 个节点一起删，手动导入的节点不动。")
                                .setPositiveButton(I18n.tr("删除")) { _, _ ->
                                    val rest = subUrls() - url
                                    prefs.edit()
                                        .putString("subUrls", rest.joinToString("\n"))
                                        .putString("subUrl", rest.firstOrNull() ?: "")
                                        .apply()
                                    synchronized(nodesLock) {
                                        nodes.removeAll { n -> n.source == sid ||
                                            (i == 0 && (n.source == "subscription" ||
                                                (n.source.isEmpty() &&
                                                    n.group == "订阅"))) }
                                    }
                                    saveNodes(); render()
                                    toast("订阅已删除")
                                }
                                .setNegativeButton(I18n.tr("取消"), null).show()
                        }
                    }.show()
            })
        }
        content.addView(navRow("更新全部订阅", "refresh", 1,
            if (subUpdating) "正在拉取…" else "重新拉取所有订阅节点") {
            updateSubscription(manual = true) })
        content.addView(navRow("订阅自动更新", "clock", 2,
            subAutoLabel()) { subAutoDialog() })
        content.addView(navRow("添加订阅", "plus", 3,
            "粘贴 / 二维码 / 文件 / 订阅链接") { addConfigDialog() })
        }
        settingsGroup("editor", "文本编辑", "配置 · 订阅 · 规则 · 策略") {
        content.addView(navRow("编辑配置", "list", 0,
            "Surge 文本，保存导入") { configTextEditor() })
        content.addView(navRow("编辑订阅", "globe", 1,
            "${subUrls().size} 条订阅链接") { subscriptionTextEditor() })
        content.addView(navRow("编辑规则", "sliders", 2,
            "${customRules().size} 条自定义规则") { rulesTextEditor() })
        content.addView(navRow("编辑策略", "apps", 3,
            "${customGroups().size} 个自定义策略组") { groupsTextEditor() })
        }
        settingsGroup("dns", "DNS", "DNS · IPv6 · 局域网绕过") {
        content.addView(navRow("DNS 设置", "compass", 2, dnsLabel()) { tab = 8; buildRoot() })
        content.addView(switchRow("IPv6", "globe", 1, "默认关，只用 IPv4", prefs.getBoolean("ipv6", false)) {
            prefs.edit().putBoolean("ipv6", it).apply(); if (connected) toast("重连后生效")
        })
        content.addView(switchRow("局域网绕过", "house", 2, "打印机、路由器、NAS 等内网直连", prefs.getBoolean("lanBypass", true)) {
            prefs.edit().putBoolean("lanBypass", it).apply(); if (connected) toast("重连后生效")
        })
        }
        settingsGroup("diag", "诊断修复", "连接诊断 · 自动恢复") {
        content.addView(navRow("连接诊断", "shield", 3,
            "网络 / 节点 / 授权 / 电池 / DNS 一键检查") { runDiagnostics() })
        content.addView(switchRow("自动恢复", "refresh", 1,
            "断线/故障/网络恢复自动重连",
            autoRecoveryEnabled()) { v ->
            prefs.edit().putBoolean("killSwitch", v)
                .putBoolean("failover", v).apply()
            toast(if (v) "自动恢复已开启" else "自动恢复已关闭，断线需手动重连")
            render()
        })
        }
        settingsGroup("lang", "语言", "界面语言") {
        content.addView(navRow("语言", "globe", 1, languageLabel()) { languageDialog() })
        }
        settingsGroup("look", "外观", "深浅色 · 桌面图标") {
        content.addView(navRow("桌面图标", "apps", 0,
            "6 种颜色，展开选择") { desktopIconPage() })
        content.addView(navRow("外观", if (dark) "moon" else "sun", 4,
            when (prefs.getString("themeMode", "system")) {
                "dark" -> "始终深色"; "light" -> "始终浅色"; else -> "跟随系统" }) {
            openDetail("外观") {
                val cur = prefs.getString("themeMode", "system")
                listOf("system" to "跟随系统", "light" to "始终浅色",
                    "dark" to "始终深色").forEach { (key, label) ->
                    choiceRow(label, cur == key) {
                        prefs.edit().putString("themeMode", key).apply()
                        buildRoot()
                    }
                }
            }
        })
        }
        settingsGroup("conn", "连接", "请求 · 延迟测试 · 更新 · 统计") {
        content.addView(navRow("请求列表", "list", 2, "每条连接的域名 / 出口 / 命中规则") { tab = 7; buildRoot() })
        content.addView(switchRow("一键去广告", "shield", 3,
            "内置广告域名拦截", prefs.getBoolean("adBlock", false)) {
            prefs.edit().putBoolean("adBlock", it).apply()
            if (connected) toast("重连后生效")
        })
        content.addView(navRow("DNS 泄漏自检", "compass", 1,
            "查出口IP / DNS / IPv6 / 系统时间") { dnsLeakCheck() })
        content.addView(switchRow("选最快：最稳定模式", "refresh", 1,
            "当前可用就不换",
            prefs.getBoolean("fastestStable", true)) {
            prefs.edit().putBoolean("fastestStable", it).apply()
        })
        content.addView(navRow("延迟测试方法", "bolt", 0,
            when (latencyMethod()) {
                "icmp" -> "ICMP"; "connect" -> "CONNECT"; else -> "TCP" } +
                " · URL 测试设置") { latencyMethodPage() })
        content.addView(navRow("检查更新", "download", 1,
            "当前 v${AppVersion.NAME} · 有新版弹窗提醒") { checkUpdate(manual = true) })
        content.addView(navRow("事件日志", "list", 2, "全部事件 / 警告筛选") { tab = 6; buildRoot() })
        content.addView(navRow("流量统计", "chart", 1, "今天/本月/上月 · 主机/策略/接口") { tab = 5; buildRoot() })
        }
        settingsGroup("share", "网络共享", "局域网共享代理") {
        content.addView(switchRow("局域网共享代理", "wifi", 2,
            lanShareLabel(), prefs.getBoolean("lanShare", false)) {
            prefs.edit().putBoolean("lanShare", it).apply()
            if (it && (prefs.getString("lanPassword", "") ?: "").isEmpty())
                prefs.edit().putString("lanPassword",
                    java.util.UUID.randomUUID().toString().take(10)).apply()
            if (connected) toast("重连后生效")
            render()
        })
        if (prefs.getBoolean("lanShare", false))
            content.addView(navRow("共享连接信息", "list", 2, lanShareLabel()) { lanShareDialog() })
        }
        settingsGroup("rules", "规则与恢复", "分应用 · 重连 · 白名单 · 日志") {
        content.addView(navRow("分应用代理", "apps", 4,
            if (perAppMode == "include") "只走VPN：已选 ${included.size} 个应用"
            else "不走VPN：已排除 ${excluded.size} 个应用") { showApps() })
        content.addView(switchRow("断线自动重连", "shield", 5, "断开后自动重连", prefs.getBoolean("killSwitch", true)) {
            prefs.edit().putBoolean("killSwitch", it).apply()
        })
        content.addView(switchRow("故障自动切换", "refresh", 1, "连接失败时自动换下一个最快节点", prefs.getBoolean("failover", true)) {
            prefs.edit().putBoolean("failover", it).apply()
        })
        content.addView(switchRow("开机自启", "clock", 0, "开机后尝试自动连接", prefs.getBoolean("bootConnect", false)) {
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
        content.addView(navRow("WiFi / 移动网络模式", "wifi", 1, netModeLabel()) { netModeDialog() })
        content.addView(navRow("流量统计图表", "chart", 3, "今日与近7天流量") { trafficChartDialog() })
        content.addView(navRow("连接历史", "clock", 4, "最近连接记录") { historyDialog() })
        content.addView(navRow("日志", "list", 0, "连接、测速、规则记录") { logsDialog() })
        content.addView(navRow("快捷开关与小组件", "pin", 5, "下拉磁贴 / 桌面小组件添加方法") {
            openDetail("快捷开关与小组件") {
                detailText("快捷磁贴：下拉通知栏 → 编辑 → 把「Nexa VPN」磁贴拖出来，点一下切换连接。\n\n桌面小组件：长按桌面空白处 → 小组件 → Nexa VPN，拖到桌面，点按切换连接。")
            }
        })
        content.addView(navRow("开源许可证", "list", 0, "sing-box / WireGuard / ZXing 声明") {
            openDetail("开源许可证") {
                detailText("sing-box core via libbox 1.14.9-lx.56 — GPL-3.0-or-later\n" +
                    "Source: github.com/Leadaxe/sing-box-lx\n" +
                    "Nexa source: github.com/qwenyunan/qingfeng-vpn\n\n" +
                    "WireGuard tunnel 1.0.20250531 — Apache-2.0\n" +
                    "ZXing core 3.5.3 — Apache-2.0\n" +
                    "Inter font — SIL OFL 1.1\n\n" +
                    "Feature ideas inspired by other open-source clients; no code copied.")
            }
        })
        content.addView(navRow("隐私与合规", "shield", 2, "不收集数据 · 请遵守当地法律法规") {
            openDetail("隐私与合规") {
                detailText("Nexa VPN 不内置任何节点、不卖节点、不收集、不上传你的数据；配置只保存在本机。\n\n请使用你自己合法取得的节点，并遵守所在国家/地区的法律法规。开发者不对违规使用负责。")
            }
        })
        }
        content.addView(tv("Nexa VPN v${AppVersion.NAME} · 节点由用户自备 · " +
            "不要开「始终开启VPN+阻断」", 11f, faint).apply { gravity = Gravity.CENTER })
        // 加入TG群放「我的」页最底部（用户定）
        content.addView(navRow("加入 Telegram 群", "globe", 2,
            "点开就是群链接") {
            runCatching {
                startActivity(Intent(Intent.ACTION_VIEW,
                    android.net.Uri.parse("https://t.me/nexa_vpn_app")))
            }.onFailure { toast("打不开链接") }
        })
    }
    /** 桌面图标 6 色：activity-alias 切换，展开后选择（用户定）。 */
    @Suppress("CyclomaticComplexMethod", "MagicNumber")
    private fun desktopIconPage() {
        val options = listOf(
            "Default" to "默认粉青", "Pink" to "粉色", "Blue" to "蓝色",
            "Green" to "绿色", "Orange" to "橙色", "Purple" to "紫色")
        val cur = prefs.getString("desktopIcon", "Default") ?: "Default"
        openDetail("桌面图标") {
            options.forEach { (key, label) ->
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    minimumHeight = dp(56)
                    setPadding(dp(12), dp(8), dp(12), dp(8))
                    background = pressable(rounded(
                        if (cur == key) selectedRowBg else cardBg, 14,
                        if (cur == key) null else hairline), 14)
                    layoutParams = LinearLayout.LayoutParams(-1, -2)
                        .apply { bottomMargin = dp(6) }
                    contentDescription = "桌面图标 $label" +
                        if (cur == key) "，已选中" else ""
                    setOnClickListener {
                        val pm = packageManager
                        options.forEach { (k, _) ->
                            pm.setComponentEnabledSetting(
                                android.content.ComponentName(
                                    packageName,
                                    "$packageName.MainActivity$k"),
                                if (k == key)
                                    android.content.pm.PackageManager
                                        .COMPONENT_ENABLED_STATE_ENABLED
                                else android.content.pm.PackageManager
                                    .COMPONENT_ENABLED_STATE_DISABLED,
                                android.content.pm.PackageManager
                                    .DONT_KILL_APP)
                        }
                        prefs.edit().putString("desktopIcon", key).apply()
                        toast("桌面图标已换：$label（桌面刷新后显示）")
                        render()
                    }
                }
                row.addView(android.widget.ImageView(this).apply {
                    val res = if (key == "Default") "ic_launcher"
                        else "ic_launcher_" + key.lowercase()
                    val id = resources.getIdentifier(res, "mipmap", packageName)
                    if (id != 0) setImageResource(id)
                    layoutParams = LinearLayout.LayoutParams(dp(40), dp(40))
                        .apply { rightMargin = dp(12) }
                })
                row.addView(tv(label, 14f, ink, cur == key),
                    LinearLayout.LayoutParams(0, -2, 1f))
                if (cur == key) row.addView(tv("✓", 14f, blue, true))
                content.addView(row)
            }
        }
    }
    private fun dnsLabel() = when (prefs.getString("dns", "system")) {
        "cloudflare" -> "Cloudflare 1.1.1.1（防泄漏推荐）"
        "google" -> "Google 8.8.8.8"
        "ali" -> "阿里 223.5.5.5"
        "dnspod" -> "DNSPod 119.29.29.29"
        "custom" -> "自定义 ${prefs.getString("dnsCustom", "")}"
        else -> "跟随节点配置"
    }
    /** DNS 设置页（用户定：点开进设置页，填入框预填好当前值）。 */
    @Suppress("LongMethod", "CyclomaticComplexMethod", "MagicNumber")
    private fun dnsSettingsTab() {
        content.addView(tv("‹ 返回", 14f, blue, true).apply {
            setPadding(0, 0, 0, dp(8))
            setOnClickListener { tab = 4; buildRoot() } })
        content.addView(tv("DNS 设置", 19f, ink, true))
        content.addView(tv("当前：${dnsLabel()}", 12f, sub))
        content.addView(spacer(8))
        content.addView(sectionTitle("普通 DNS"))
        val plainOpts = listOf(
            "system" to "跟随节点配置",
            "cloudflare" to "Cloudflare 1.1.1.1",
            "google" to "Google 8.8.8.8",
            "ali" to "阿里 223.5.5.5",
            "dnspod" to "DNSPod 119.29.29.29",
            "custom" to "自定义（下方填）")
        val curDns = prefs.getString("dns", "system")
        plainOpts.forEach { (key, label) ->
            val sel = curDns == key
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(12), dp(9), dp(12), dp(9))
                background = pressable(rounded(
                    if (sel) selectedRowBg else cardBg, 14,
                    if (sel) null else hairline), 14)
                layoutParams = LinearLayout.LayoutParams(-1, -2)
                    .apply { bottomMargin = dp(5) }
                setOnClickListener {
                    prefs.edit().putString("dns", key).apply()
                    if (connected) toast("DNS 已保存，重连后生效")
                    render()
                }
            }
            row.addView(tv(label, 14f, ink, sel),
                LinearLayout.LayoutParams(0, -2, 1f))
            if (sel) row.addView(tv("✓", 14f, blue, true))
            content.addView(row)
        }
        val customInput = input("自定义 DNS IP，多个逗号分隔").apply {
            setText((prefs.getString("dnsCustom", "") ?: "").ifBlank {
                when (curDns) {
                    "google" -> "8.8.8.8, 8.8.4.4"
                    "ali" -> "223.5.5.5, 223.6.6.6"
                    "dnspod" -> "119.29.29.29, 182.254.116.116"
                    else -> "1.1.1.1, 1.0.0.1"
                } })
        }
        content.addView(customInput)
        content.addView(pillButton("保存自定义 DNS") {
            val v = customInput.text.toString().trim()
            val err = DnsValidate.validatePlainDnsList(v)
            if (err != null) toast(err) else {
                val ips = v.split(",").map { it.trim() }
                    .filter { it.isNotEmpty() }.distinct()
                prefs.edit().putString("dns", "custom")
                    .putString("dnsCustom", ips.joinToString(", ")).apply()
                toast("DNS 已保存" + if (connected) "，重连后生效" else "")
                render()
            }
        })
        content.addView(sectionTitle("加密 DNS"))
        val dohOpts = listOf(
            "" to "关闭加密 DNS",
            "https://cloudflare-dns.com/dns-query" to "DoH · Cloudflare",
            "https://dns.google/dns-query" to "DoH · Google",
            "https://dns.alidns.com/dns-query" to "DoH · 阿里",
            "quic://dns.alidns.com" to "DoQ · 阿里",
            "https://doh.pub/dns-query" to "DoH · 腾讯 doh.pub")
        val curDoh = prefs.getString("doh", "") ?: ""
        dohOpts.forEach { (url, label) ->
            val sel = curDoh == url
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(12), dp(9), dp(12), dp(9))
                background = pressable(rounded(
                    if (sel) selectedRowBg else cardBg, 14,
                    if (sel) null else hairline), 14)
                layoutParams = LinearLayout.LayoutParams(-1, -2)
                    .apply { bottomMargin = dp(5) }
                setOnClickListener {
                    prefs.edit().putString("doh", url)
                        .putString("dot", "").apply()
                    toast("加密DNS已保存" + if (connected) "，重连后生效" else "")
                    render()
                }
            }
            row.addView(tv(label, 14f, ink, sel),
                LinearLayout.LayoutParams(0, -2, 1f))
            if (sel) row.addView(tv("✓", 14f, blue, true))
            content.addView(row)
        }
        val dohInput = input("自定义加密DNS https:// 或 quic://").apply {
            setText(curDoh.ifBlank { "https://cloudflare-dns.com/dns-query" })
        }
        content.addView(dohInput)
        content.addView(pillButton("保存加密 DNS") {
            val v = dohInput.text.toString().trim()
            val err = DnsValidate.validateDoh(v)
            if (err != null) toast(err) else {
                prefs.edit().putString("doh", v).apply()
                toast("加密DNS已保存" + if (connected) "，重连后生效" else "")
                render()
            }
        })
        content.addView(switchRow("分流 DNS", "compass", 2,
            "国内域名走国内 DNS",
            prefs.getBoolean("dnsSplit", true)) {
            prefs.edit().putBoolean("dnsSplit", it).apply()
            if (connected) toast("重连后生效")
        })
        content.addView(navRow("本地 DNS 映射", "list", 2,
            "${hostMappings().size} 条") { hostsDialog() })
        content.addView(tv(
            "WireGuard 只支持普通 DNS；加密/分流/映射在 sing-box 核心生效。",
            11f, faint))
    }
    /** 延迟测试方法页（照用户截图：TCP/ICMP/CONNECT + URL 测试设置）。 */
    @Suppress("MagicNumber")
    private fun latencyMethodPage() {
        openDetail("延迟测试方法") {
            val cur = latencyMethod()
            choiceRow("TCP", cur == "tcp") {
                prefs.edit().putString("latencyMethod", "tcp").apply()
                render() }
            choiceRow("ICMP", cur == "icmp") {
                prefs.edit().putString("latencyMethod", "icmp").apply()
                render() }
            val connectRow = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                minimumHeight = dp(52)
                setPadding(dp(12), dp(9), dp(12), dp(9))
                background = pressable(rounded(
                    if (cur == "connect") selectedRowBg else cardBg, 14,
                    if (cur == "connect") null else hairline), 14)
                layoutParams = LinearLayout.LayoutParams(-1, -2)
                    .apply { bottomMargin = dp(5) }
                setOnClickListener {
                    prefs.edit().putString("latencyMethod", "connect").apply()
                    render()
                }
            }
            val connectHead = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL }
            connectHead.addView(tv("CONNECT", 14f, ink, cur == "connect"),
                LinearLayout.LayoutParams(0, -2, 1f))
            if (cur == "connect")
                connectHead.addView(tv("✓", 14f, blue, true))
            connectRow.addView(connectHead)
            connectRow.addView(tv("通过代理服务器测试 URL 请求。",
                12f, sub))
            content.addView(connectRow)
            content.addView(spacer(10))
            content.addView(navRow("URL 测试设置", "globe", 1,
                latencyUrl()) { latencyUrlPage() })
            detailText("CONNECT 只测当前连接节点（经代理请求上方 URL）；" +
                "未连接或测其他节点时自动降级 TCP/ICMP，不冒充结果。")
        }
    }
    private fun latencyUrlPage() {
        openDetail("URL 测试设置") {
            val presets = listOf(
                "https://www.gstatic.com/generate_204",
                "https://www.cloudflare.com/cdn-cgi/trace",
                "https://captive.apple.com/hotspot-detect.html",
                "https://www.msftconnecttest.com/connecttest.txt")
            presets.forEach { url ->
                choiceRow(url, latencyUrl() == url) {
                    prefs.edit().putString("latencyUrl", url).apply()
                    render() }
            }
            val input = input("自定义测试 URL https://…").apply {
                setText(latencyUrl()) }
            content.addView(input)
            content.addView(pillButton("保存 URL") {
                val v = input.text.toString().trim()
                val uri = runCatching { java.net.URI(v) }.getOrNull()
                if (uri?.host.isNullOrBlank() ||
                    uri?.scheme !in listOf("http", "https"))
                    toast("URL 不对，要 http:// 或 https:// 开头带域名")
                else {
                    prefs.edit().putString("latencyUrl", v).apply()
                    toast("已保存"); render()
                }
            })
            content.addView(pillButton("恢复默认", primary = false) {
                prefs.edit().remove("latencyUrl").apply(); render() })
        }
    }
    /** 文本编辑器：整页编辑，预填当前内容，保存校验。 */
    private fun textEditorPage(title: String, initial: String,
                               hint: String, onSave: (String) -> Unit) {
        openDetail(title) {
            val et = EditText(this).apply {
                setText(initial); setSelection(0)
                textSize = 13f; surgeFont(400, 13f)
                minLines = 16; gravity = Gravity.TOP
                this.hint = hint
                inputType = InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                    InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                layoutParams = LinearLayout.LayoutParams(-1, -2)
                    .apply { bottomMargin = dp(8) }
            }
            content.addView(et)
            content.addView(pillButton("保存") { onSave(et.text.toString()) })
        }
    }
    @Suppress("ComplexCondition")
    private fun configTextEditor() {
        val initial = SurgeConfig.exportWithReport(
            nodes, allGroups(), customRules()).text
        textEditorPage("编辑配置", initial, "Surge 配置文本") { raw ->
            val parsed = SurgeConfig.parse(raw)
            if (parsed.errors.isNotEmpty() && parsed.nodes.isEmpty() &&
                parsed.rules.isEmpty() && parsed.groups.isEmpty())
                toast("语法错误（${parsed.errors.size} 处）：" +
                    parsed.errors.first())
            else {
                if (parsed.errors.isNotEmpty())
                    toast("部分行有误（${parsed.errors.size} 处）：" +
                        parsed.errors.first())
                importWithConfirm(raw, parsed.nodes, parsed.groups,
                    "文本编辑配置", surgeRules = parsed.rules)
            }
        }
    }
    @Suppress("ComplexCondition")
    private fun subscriptionTextEditor() {
        textEditorPage("编辑订阅", subUrls().joinToString("\n"),
            "订阅链接，每行一条 https://…") { raw ->
            val urls = raw.lines().map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
            val normalized = urls.map { normalizeSubUrl(it) }
            val bad = normalized.indexOfFirst { it == null }
            if (bad >= 0) toast("第 ${bad + 1} 条订阅链接不对")
            else {
                val ok = normalized.filterNotNull().distinct()
                prefs.edit().putString("subUrls", ok.joinToString("\n"))
                    .putString("subUrl", ok.firstOrNull() ?: "").apply()
                toast("已保存 ${ok.size} 条订阅，点更新全部订阅拉取")
                tab = 4; buildRoot()
            }
        }
    }
    private fun rulesTextEditor() {
        textEditorPage("编辑规则", TextEdit.rulesToText(customRules()),
            "域名后缀,example.com,直连") { raw ->
            val (rules, bad) = TextEdit.parseRules(raw)
            if (bad.isNotEmpty())
                toast("第 ${bad.joinToString("、")} 行格式不对，未保存")
            else {
                saveRules(rules)
                toast("已保存 ${rules.size} 条规则" +
                    if (connected) "，重连后生效" else "")
                tab = 4; buildRoot()
            }
        }
    }
    private fun groupsTextEditor() {
        textEditorPage("编辑策略", TextEdit.groupsToText(customGroups()),
            "组名,延迟选择,节点1|节点2") { raw ->
            val (groups, bad) = TextEdit.parseGroups(raw)
            if (bad.isNotEmpty())
                toast("第 ${bad.joinToString("、")} 行格式不对，未保存")
            else {
                saveGroups(groups)
                toast("已保存 ${groups.size} 个策略组")
                tab = 4; buildRoot()
            }
        }
    }
    private fun subAutoLabel() = when (val h = prefs.getInt("subAutoHours", 0)) {
        0 -> "关闭（手动更新）"; else -> "每${h}小时后台自动更新（连接中跳过）"
    }
    private fun subAutoDialog() {
        openDetail("订阅自动更新") {
            val cur = prefs.getInt("subAutoHours", 0)
            listOf(0 to "关闭", 6 to "每6小时", 12 to "每12小时",
                24 to "每24小时").forEach { (h, label) ->
                choiceRow(label, cur == h) {
                    prefs.edit().putInt("subAutoHours", h).apply()
                    SubUpdateReceiver.schedule(this, h); render()
                }
            }
        }
    }
    private fun netModeLabel(): String {
        val wifi = prefs.getString("wifiMode", ""); val mobile = prefs.getString("mobileMode", "")
        fun l(s: String?) = when (s) { "RULE" -> "规则"; "GLOBAL" -> "全局"; "DIRECT" -> "直连"; else -> "跟随当前" }
        return "WiFi：${l(wifi)} · 移动：${l(mobile)}"
    }
    private fun netModeDialog() {
        openDetail("WiFi / 移动网络模式") {
            val labels = listOf("" to "跟随当前", "RULE" to "规则模式",
                "GLOBAL" to "全局模式", "DIRECT" to "直连模式")
            content.addView(sectionTitle("WiFi 时用"))
            labels.forEach { (key, label) ->
                choiceRow(label, (prefs.getString("wifiMode", "") ?: "") == key) {
                    prefs.edit().putString("wifiMode", key).apply(); render()
                    toast("下次打开App时按当前网络套用")
                }
            }
            content.addView(sectionTitle("移动网络时用"))
            labels.forEach { (key, label) ->
                choiceRow(label, (prefs.getString("mobileMode", "") ?: "") == key) {
                    prefs.edit().putString("mobileMode", key).apply(); render()
                    toast("下次打开App时按当前网络套用")
                }
            }
        }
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
        val hist = TrafficStats.parseHist(prefs.getString("trafficHist", "") ?: "")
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
        openDetail("近7天流量") {
            content.addView(view)
            detailText("今日 ↓ ${fmt(prefs.getLong("todayRx", 0))} ↑ " +
                "${fmt(prefs.getLong("todayTx", 0))} · 累计 ↓ " +
                "${fmt(prefs.getLong("totalRx", 0))} ↑ " +
                fmt(prefs.getLong("totalTx", 0)))
        }
    }
    private fun historyDialog() {
        openDetail("连接历史") {
            val h = prefs.getString("history", "") ?: ""
            detailText(if (h.isBlank()) "暂无记录" else h)
            content.addView(pillButton("清空历史", primary = false) {
                prefs.edit().remove("history").apply(); render()
                toast("已清空")
            })
        }
    }
    @Suppress("CyclomaticComplexMethod", "MagicNumber")
    private fun logsDialog() {
        openDetail("日志") {
            val selectedCats = (prefs.getStringSet("logFilterCats", null)
                ?: LogFilter.CATEGORIES.toSet()).toMutableSet()
            content.addView(navRow("过滤器", "list", 0,
                selectedCats.joinToString("、")) {
                openDetail("过滤器") {
                    val cats = (prefs.getStringSet("logFilterCats", null)
                        ?: LogFilter.CATEGORIES.toSet()).toMutableSet()
                    LogFilter.CATEGORIES.forEachIndexed { i, cat ->
                        if (i == 3) content.addView(sectionTitle("脚本"))
                        choiceRow(cat, cat in cats) {
                            if (cat in cats) cats.remove(cat) else cats.add(cat)
                            prefs.edit().putStringSet("logFilterCats",
                                cats.toSet()).apply()
                            render()
                        }
                    }
                    detailText("未勾选的项目将被排除。")
                }
            })
            val lines = LogFilter.filter(
                detailLogText.lines().filter { it.isNotBlank() }, selectedCats)
            if (detailLogText.isBlank()) {
                detailText("正在读取…")
                thread {
                    val all = CoreLog.read(this).ifEmpty { LogStore.lines }
                    detailLogText = if (all.isEmpty()) "暂无日志"
                        else all.takeLast(300).joinToString("\n")
                    runOnUiThread { if (tab == 9) render() }
                }
            } else if (lines.isEmpty()) {
                detailText("当前过滤器下暂无日志")
            } else {
                val logCard = whiteCard()
                lines.forEach { line ->
                    logCard.addView(tv(line, 12f,
                        if (LogFilter.isAbnormal(line)) red else green))
                }
                content.addView(logCard)
            }
            content.addView(pillButton("导出当前日志", primary = false) {
                val text = lines.joinToString("\n")
                val cm = getSystemService(ClipboardManager::class.java)
                cm?.setPrimaryClip(sensitiveClip("Nexa日志", text))
                runCatching {
                    startActivity(Intent.createChooser(
                        Intent(Intent.ACTION_SEND).setType("text/plain")
                            .putExtra(Intent.EXTRA_SUBJECT, "Nexa日志")
                            .putExtra(Intent.EXTRA_TEXT, text),
                        "导出日志"))
                }.onFailure { toast("日志已复制到剪贴板") }
            })
            content.addView(pillButton("清空全部日志", primary = false) {
                LogStore.lines.clear(); CoreLog.clear(this)
                detailLogText = "暂无日志"; render(); toast("已清空")
            })
        }
    }
    @Suppress("MagicNumber")
    private fun switchRow(title: String, icon: String, idx: Int, subText: String, value: Boolean,
                          onChange: (Boolean) -> Unit): LinearLayout {
        val c = whiteCard()
        c.orientation = LinearLayout.HORIZONTAL; c.gravity = Gravity.CENTER_VERTICAL
        c.background = pressable(rounded(cardBg, 24, hairline), 24)
        c.setPadding(dp(12), dp(10), dp(12), dp(10))
        c.minimumHeight = dp(56)
        (c.layoutParams as? LinearLayout.LayoutParams)?.bottomMargin = dp(6)
        c.addView(iconBadge(icon, idx, 34))
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(tv(title, 14f, ink, true)); col.addView(tv(subText, 12f, sub))
        c.addView(col, LinearLayout.LayoutParams(0, -2, 1f))
        c.contentDescription = "$title，${if (value) "开" else "关"}"
        val sw = Switch(this).apply {
            contentDescription = title
            isChecked = value
            thumbTintList = ColorStateList.valueOf(Color.WHITE)
            trackTintList = ColorStateList(arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
                intArrayOf(green, if (dark) Color.parseColor("#334155") else Color.parseColor("#D0D5DD")))
            setOnCheckedChangeListener { _, v -> onChange(v) } }
        c.addView(sw)
        c.setOnClickListener { sw.isChecked = !sw.isChecked }
        return c
    }
    @Suppress("MagicNumber")
    private fun navRow(title: String, icon: String, idx: Int, subText: String, onClick: () -> Unit): LinearLayout {
        val c = whiteCard()
        c.orientation = LinearLayout.HORIZONTAL; c.gravity = Gravity.CENTER_VERTICAL
        c.background = pressable(rounded(cardBg, 24, hairline), 24)
        c.contentDescription = "$title，$subText"
        c.setOnClickListener { onClick() }
        c.setPadding(dp(12), dp(10), dp(12), dp(10))
        c.minimumHeight = dp(56)
        (c.layoutParams as? LinearLayout.LayoutParams)?.bottomMargin = dp(6)
        c.addView(iconBadge(icon, idx, 34))
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(tv(title, 14f, ink, true)); col.addView(tv(subText, 12f, sub))
        c.addView(col, LinearLayout.LayoutParams(0, -2, 1f))
        c.addView(IconView("chevR", faint, 18))
        return c
    }
    private fun showApps() {
        AlertDialog.Builder(this).setTitle(I18n.tr("分应用模式"))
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
                    .setPositiveButton(I18n.tr("完成")) { _, _ ->
                        render()
                        if (mode == "include" && chosen.isEmpty())
                            toast("还没选应用：连接会被拦截，先选至少一个")
                        else if (connected) AlertDialog.Builder(this)
                            .setTitle(I18n.tr("分应用已保存"))
                            .setMessage(I18n.tr("分应用代理要重连才生效，现在重连吗？"))
                            .setPositiveButton(I18n.tr("立即重连")) { _, _ ->
                                flushTraffic(); reconnect(selected()) }
                            .setNegativeButton(I18n.tr("稍后"), null).show()
                    }.show()
            }
        }
    }

    // ---------- v4.0 多语言 ----------
    private fun applyLanguage() {
        val mode = prefs.getString("langMode", "auto") ?: "auto"
        I18n.lang = if (mode != "auto") mode else {
            val sys = resources.configuration.locales[0].language
            if (sys in I18n.LANGS) sys else "en"
        }
        // 阿拉伯语 RTL：保持 LTR 布局防崩，文字本身正常渲染
        window.decorView.layoutDirection = View.LAYOUT_DIRECTION_LTR
    }
    private fun languageLabel(): String {
        val mode = prefs.getString("langMode", "auto") ?: "auto"
        return if (mode == "auto") I18n.tr("跟随系统") else I18n.NAMES[mode] ?: mode
    }
    private fun languageDialog() {
        openDetail("语言") {
            val codes = listOf("auto") + I18n.LANGS
            val cur = prefs.getString("langMode", "auto")
            codes.forEach { code ->
                choiceRow(if (code == "auto") "跟随系统"
                    else I18n.NAMES[code] ?: code, cur == code) {
                    prefs.edit().putString("langMode", code).apply()
                    applyLanguage(); buildRoot()
                }
            }
        }
    }

    // ---------- v4.0 检查更新（GitHub Release，无自有后台） ----------
    private fun maybeAutoCheckUpdate() {
        val last = prefs.getLong("lastUpdateCheckAt", 0)
        if (!UpdateLogic.shouldAutoCheck(last, System.currentTimeMillis())) return
        checkUpdate(manual = false)
    }
    private fun checkUpdate(manual: Boolean) {
        thread {
            val rel = runCatching {
                val conn = URL("https://api.github.com/repos/qwenyunan/qingfeng-vpn/releases/latest")
                    .openConnection() as HttpURLConnection
                conn.connectTimeout = 8000; conn.readTimeout = 8000
                conn.setRequestProperty("User-Agent", AppVersion.UA)
                conn.setRequestProperty("Accept", "application/vnd.github+json")
                val body = conn.inputStream.bufferedReader().readText()
                conn.disconnect()
                UpdateLogic.parseRelease(body)
            }.getOrNull()
            runOnUiThread {
                prefs.edit().putLong("lastUpdateCheckAt", System.currentTimeMillis()).apply()
                if (rel == null) {
                    if (manual) toast("检查更新失败，稍后再试")
                    return@runOnUiThread
                }
                if (!UpdateLogic.isNewer(rel.tag, AppVersion.NAME)) {
                    if (manual) toast("已是最新版本 v${AppVersion.NAME}")
                    return@runOnUiThread
                }
                if (!manual && (prefs.getString("skipUpdateTag", "") == rel.tag ||
                        updateDialogShownFor == rel.tag)) return@runOnUiThread
                updateDialogShownFor = rel.tag
                val notes = rel.notes.lineSequence().filter { it.isNotBlank() }
                    .take(6).joinToString("\n")
                AlertDialog.Builder(this)
                    .setTitle(I18n.tr("发现新版本") + " " + rel.tag)
                    .setMessage((if (notes.isBlank()) rel.name else notes))
                    .setPositiveButton(I18n.tr("下载更新")) { _, _ ->
                        runCatching { startActivity(Intent(Intent.ACTION_VIEW,
                            android.net.Uri.parse(rel.url))) }
                    }
                    .setNeutralButton(I18n.tr("不再提醒本版")) { _, _ ->
                        prefs.edit().putString("skipUpdateTag", rel.tag).apply() }
                    .setNegativeButton(I18n.tr("以后再说"), null)
                    .show()
            }
        }
    }

    // ---------- v4.0 请求列表（sing-box clash_api 真数据） ----------
    private fun pollRequests() {
        val node = nodes.firstOrNull { it.id == connectedNodeId } ?: return
        if (clashSecret.isEmpty()) return
        val secret = clashSecret
        thread {
            val fresh = runCatching {
                val conn = URL("http://127.0.0.1:${SingBoxConfig.CLASH_PORT}/connections")
                    .openConnection() as HttpURLConnection
                conn.connectTimeout = REQ_TIMEOUT_MS; conn.readTimeout = REQ_TIMEOUT_MS
                conn.setRequestProperty("Authorization", "Bearer $secret")
                val body = conn.inputStream.bufferedReader().readText()
                conn.disconnect()
                RequestEntry.fromClashJson(body, System.currentTimeMillis())
            }.getOrDefault(emptyList())
            if (fresh.isEmpty()) return@thread
            val old = (prefs.getString("requestLog", "") ?: "").lines()
                .mapNotNull { RequestEntry.parse(it) }
            val merged = RequestEntry.merge(old, fresh)
            prefs.edit().putString("requestLog",
                merged.joinToString("\n") { it.serialize() }).apply()
            if (tab == 7) runOnUiThread { render() }
        }
    }
    @Suppress("CyclomaticComplexMethod", "MagicNumber")
    private fun requestsTab() {
        val hero = gradCard(2)
        hero.addView(rowOf(
            LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
                addView(tv("请求列表", 13f, blue, true))
                addView(tv("每条连接走了哪里", 24f, ink, true))
                addView(tv("sing-box 节点为核心真数据；WireGuard 隧道层拿不到单条请求，不显示假数据", 13f, sub))
            }.apply { layoutParams = LinearLayout.LayoutParams(0, -2, 1f) },
            iconBadge("list", 2, 64)))
        content.addView(hero)
        val all = (prefs.getString("requestLog", "") ?: "").lines()
            .mapNotNull { RequestEntry.parse(it) }
        val chipRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        listOf("all" to "全部", "proxy" to "代理", "direct" to "直连", "reject" to "拒绝")
            .forEach { (k, label) ->
                chipRow.addView(chip(label, reqFilter == k) { reqFilter = k; render() })
            }
        chipRow.addView(Space(this), LinearLayout.LayoutParams(0, -2, 1f))
        chipRow.addView(chip("清空") {
            prefs.edit().putString("requestLog", "").apply(); render(); toast("已清空")
        })
        content.addView(chipRow)
        content.addView(spacer(10))
        val rows = all.filter { reqFilter == "all" || it.action == reqFilter }.take(100)
        if (rows.isEmpty()) {
            content.addView(emptyCard("暂无请求记录",
                "连接 sing-box 节点后浏览网页，这里会记录每条连接的域名、出口和命中规则"))
            return
        }
        val fmtT = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
        rows.forEach { e ->
            val c = whiteCard()
            val actLabel = when (e.action) { "proxy" -> "代理"; "direct" -> "直连"; else -> "拒绝" }
            val actColor = when (e.action) { "proxy" -> blue; "direct" -> green; else -> red }
            c.addView(rowOf(tv(e.host, 15f, ink, true).apply {
                    layoutParams = LinearLayout.LayoutParams(0, -2, 1f); maxLines = 1 },
                tv(actLabel, 13f, actColor, true)))
            c.addView(tv("${fmtT.format(Date(e.ts))} · ${e.outbound} · " +
                I18n.tr("规则") + " ${e.rule} · ↓ ${fmt(e.down)} ↑ ${fmt(e.up)}", 12f, sub))
            content.addView(c)
        }
        if (all.size > rows.size) content.addView(tv(
            I18n.tr("共") + " ${all.size} " + I18n.tr("条，只显示最近100条"), 12f, faint)
            .apply { gravity = Gravity.CENTER })
    }

    // ---------- v4.0 首次三步引导 ----------
    private fun maybeOnboarding() {
        if (prefs.getBoolean("onboardedV40", false)) return
        prefs.edit().putBoolean("onboardedV40", true).apply()
        AlertDialog.Builder(this)
            .setTitle(I18n.tr("欢迎使用 Nexa VPN"))
            .setMessage(I18n.tr("三步开始：\n1. 到「导入」粘贴订阅链接或节点配置\n2. 到「代理」选一个节点\n3. 回首页点电源按钮连接"))
            .setPositiveButton(I18n.tr("去导入")) { _, _ -> tab = 3; buildRoot() }
            .setNegativeButton(I18n.tr("知道了"), null)
            .show()
    }


    // ---------- v4.1 ----------
    private fun lanShareLabel(): String {
        if (!prefs.getBoolean("lanShare", false)) return "同WiFi设备可用本机代理（默认关）"
        val ip = V41.lanIp() ?: "本机IP"
        return "$ip:${SingBoxConfig.LAN_PORT} · 账号 nexa · 密码见详情"
    }
    @Suppress("MagicNumber", "MaxLineLength")
    private fun lanShareDialog() {
        openDetail("局域网共享代理") {
            val ip = V41.lanIp() ?: "（未连WiFi，查不到本机IP）"
            val pass = prefs.getString("lanPassword", "") ?: ""
            val text = "socks5://nexa:$pass@$ip:${SingBoxConfig.LAN_PORT}"
            V41.qrBitmap(text)?.let { bmp ->
                content.addView(android.widget.ImageView(this).apply {
                    setImageBitmap(bmp)
                    layoutParams = LinearLayout.LayoutParams(dp(220), dp(220))
                        .apply { gravity = Gravity.CENTER
                            bottomMargin = dp(10) } })
            }
            detailText("地址 $ip  端口 ${SingBoxConfig.LAN_PORT}\n" +
                "账号 nexa  密码 $pass\n" +
                "同WiFi设备填 SOCKS5/HTTP 代理即可。密码别外传，不用时关掉。")
            content.addView(pillButton("换密码", primary = false) {
                prefs.edit().putString("lanPassword",
                    java.util.UUID.randomUUID().toString().take(10)).apply()
                toast("已换密码，重连后生效"); render()
            })
        }
    }
    @Suppress("MagicNumber", "MaxLineLength", "CyclomaticComplexMethod")
    /**
     * 连接诊断与修复（YueLink 诊断入口）：采集网络/节点/授权/核心/电池/
     * 私有DNS/加密DNS/自动恢复状态，给结论并提供一键修复动作。
     * 报告不含节点地址与凭据，可复制发给开发者。
     */
    private fun runDiagnostics() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val caps = runCatching { cm?.getNetworkCapabilities(cm.activeNetwork) }
            .getOrNull()
        val pm = getSystemService(android.os.PowerManager::class.java)
        val sel = selected()
        val input = Diagnostics.Input(
            hasNetwork = caps != null,
            networkValidated = caps?.hasCapability(
                NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
            networkLabel = networkType(),
            vpnAuthorized = VpnService.prepare(this) == null,
            connected = connected,
            connecting = connecting,
            coreAlive = CoreState.read(this)?.isAlive() == true ||
                runCatching { backend.getState(tunnel) == Tunnel.State.UP }
                    .getOrDefault(false),
            nodeCount = nodes.size,
            selectedNodeName = sel?.name,
            selectedStatus = sel?.let { NodeInsights.status(it) },
            batteryWhitelisted =
                pm?.isIgnoringBatteryOptimizations(packageName) == true,
            privateDnsMode = runCatching {
                android.provider.Settings.Global.getString(
                    contentResolver, "private_dns_mode") ?: ""
            }.getOrDefault(""),
            encryptedDns = (prefs.getString("doh", "") ?: "").isNotBlank() ||
                (prefs.getString("dot", "") ?: "").isNotBlank(),
            autoRecovery = autoRecoveryEnabled(),
            legacyDevice = isLegacyDevice(),
            modeLabel = mode().label
        )
        val items = Diagnostics.evaluate(input)
        val report = "Nexa VPN v${AppVersion.NAME} 连接诊断\n" +
            "设备：${Build.MANUFACTURER} ${Build.MODEL} " +
            "Android ${Build.VERSION.RELEASE}(API${Build.VERSION.SDK_INT})\n\n" +
            Diagnostics.report(items)
        LogStore.add("连接诊断：${Diagnostics.summary(items)}")
        AlertDialog.Builder(this)
            .setTitle("连接诊断")
            .setMessage(report)
            .setPositiveButton("一键修复") { _, _ -> diagnosticsRepair(input) }
            .setNeutralButton("复制报告") { _, _ ->
                val clipboard = getSystemService(ClipboardManager::class.java)
                clipboard?.setPrimaryClip(ClipData.newPlainText("Nexa诊断报告", report))
                toast("诊断报告已复制（不含节点地址）")
            }
            .setNegativeButton("知道了", null)
            .show()
    }

    /** 一键修复：能自动做的直接做，要系统确认的跳系统页并说明。 */
    @Suppress("CyclomaticComplexMethod")
    private fun diagnosticsRepair(input: Diagnostics.Input) {
        val done = mutableListOf<String>()
        if (!input.autoRecovery) {
            prefs.edit().putBoolean("killSwitch", true)
                .putBoolean("failover", true).apply()
            done.add("已开启自动恢复")
        }
        if (!input.encryptedDns) {
            prefs.edit().putString("doh", "https://cloudflare-dns.com/dns-query")
                .apply()
            done.add("已开启加密 DNS（DoH）" +
                if (connected) "，重连后生效" else "")
        }
        if (input.nodeCount > 0 && !testing &&
            nodes.none { NodeInsights.isAvailable(it) }) {
            done.add("正在批量测延迟，测完按评分选节点")
            batchLatency()
        }
        val needsSystem = mutableListOf<String>()
        if (!input.batteryWhitelisted) needsSystem.add("电池白名单")
        if (input.privateDnsMode == "hostname") needsSystem.add("私有 DNS 改自动")
        if (!input.vpnAuthorized && !input.connected)
            needsSystem.add("断开其他 VPN 后点连接授权")
        val msg = buildString {
            if (done.isNotEmpty()) append(done.joinToString("\n") { "✓ $it" })
            if (needsSystem.isNotEmpty()) {
                if (isNotEmpty()) append("\n\n")
                append("还需你确认：\n")
                append(needsSystem.joinToString("\n") { "· $it" })
            }
            if (isEmpty()) append("没有需要修复的项")
        }
        AlertDialog.Builder(this)
            .setTitle("修复结果")
            .setMessage(msg)
            .setPositiveButton(
                if (!input.batteryWhitelisted) "去加电池白名单" else "知道了"
            ) { _, _ ->
                if (!input.batteryWhitelisted) runCatching {
                    startActivity(Intent(
                        android.provider.Settings
                            .ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        android.net.Uri.parse("package:$packageName")))
                }.onFailure { toast("打开失败，请在系统设置里手动加白名单") }
                render()
            }
            .setNeutralButton("看日志") { _, _ -> logsDialog() }
            .setNegativeButton("关闭") { _, _ -> render() }
            .show()
        render()
    }

    @Suppress("CyclomaticComplexMethod", "MaxLineLength", "MagicNumber")
    private fun dnsLeakCheck() {
        toast("正在自检…")
        thread {
            val sb = StringBuilder()
            // 系统DNS
            val dnsServers = runCatching {
                val cm = getSystemService(ConnectivityManager::class.java)
                cm?.getLinkProperties(cm.activeNetwork)?.dnsServers
                    ?.joinToString("、") { it.hostAddress ?: "" }
            }.getOrNull()
            sb.append("系统 DNS：${dnsServers ?: "未知"}\n")
            sb.append("加密 DNS：${if ((prefs.getString("doh", "") ?: "").isNotBlank()) "已开启" else "未开启（建议在 DNS 设置里开 DoH）"}\n")
            sb.append("IPv6：${if (prefs.getBoolean("ipv6", false)) "已开启（走代理）" else "关闭，IPv6 流量被拒绝防绕过"}\n")
            // 出口IP（经代理入口/直连）
            fun fetchTrace(viaProxy: Boolean): String? = runCatching {
                if (viaProxy && connected && mixedPassword.isNotEmpty()) {
                    Socks5.connect("127.0.0.1", SingBoxConfig.MIXED_PORT,
                        mixedUser, mixedPassword, "1.1.1.1", 443, 6000).use { socket ->
                        val (_, ins, _) = Socks5.httpGet(socket, "1.1.1.1", 443,
                            "/cdn-cgi/trace", true, 6000)
                        ins.bufferedReader().readText().lines()
                            .firstOrNull { it.startsWith("ip=") }
                            ?.removePrefix("ip=")
                    }
                } else {
                    val conn = java.net.URL("https://1.1.1.1/cdn-cgi/trace")
                        .openConnection() as java.net.HttpURLConnection
                    conn.connectTimeout = 6000; conn.readTimeout = 6000
                    val body = conn.inputStream.bufferedReader().readText()
                    conn.disconnect()
                    body.lines().firstOrNull { it.startsWith("ip=") }?.removePrefix("ip=")
                }
            }.getOrNull()
            val exitIp = fetchTrace(true)
            sb.append("出口 IP：${exitIp ?: "查不到（未连接或网络不通）"}\n")
            sb.append("连接状态：${if (connected) "已连接 ${selected()?.name ?: ""}" else "未连接"}\n")
            val autoTime = runCatching {
                android.provider.Settings.Global.getInt(contentResolver,
                    android.provider.Settings.Global.AUTO_TIME, 1) == 1
            }.getOrDefault(true)
            sb.append("系统时间：${if (autoTime) "自动（正常）" else "手动设置，跨时区可能导致 TLS 失败，建议开自动时间"}\n")
            sb.append(if (connected && exitIp != null)
                "结论：流量经代理出口，DNS ${if ((prefs.getString("doh", "") ?: "").isNotBlank()) "加密" else "未加密但经核心分流"}，未发现明显泄漏。"
            else "结论：未连接时自检只看本机设置，连接后再测一次看出口。")
            runOnUiThread {
                AlertDialog.Builder(this).setTitle(I18n.tr("DNS 泄漏自检"))
                    .setMessage(sb.toString())
                    .setPositiveButton(I18n.tr("知道了"), null).show()
            }
        }
    }
    @Suppress("MagicNumber", "MaxLineLength")
    private fun handleDeepLink(data: String) {
        val parsed = V41.parseDeepLink(data)
        if (parsed == null) { toast("深链接格式不对"); return }
        if (parsed.startsWith("link:")) {
            val link = parsed.removePrefix("link:")
            AlertDialog.Builder(this).setTitle(I18n.tr("导入节点？"))
                .setMessage("外部链接请求导入一个节点，确认来源可信再导入。")
                .setPositiveButton(I18n.tr("导入")) { _, _ ->
                    thread {
                        val (list, groups) = ConfigParser.parseAll(link)
                        runOnUiThread {
                            if (list.isEmpty()) toast("节点链接解析失败")
                            else importWithConfirm(link, list, groups, "深链接导入")
                        }
                    }
                }.setNegativeButton(I18n.tr("取消"), null).show()
        } else {
            AlertDialog.Builder(this).setTitle(I18n.tr("导入订阅？"))
                .setMessage("外部链接请求导入订阅：${V41.maskUrl(parsed)}\n确认来源可信再导入。")
                .setPositiveButton(I18n.tr("导入")) { _, _ ->
                    val urls = (subUrls() + parsed).distinct()
                    prefs.edit().putString("subUrls", urls.joinToString("\n"))
                        .putString("subUrl", urls.first()).apply()
                    updateSubscription(manual = true)
                }.setNegativeButton(I18n.tr("取消"), null).show()
        }
    }
    @Suppress("MagicNumber", "MaxLineLength")
    private fun checkSubExpiryWarning() {
        val nowSec = System.currentTimeMillis() / 1000
        subUrls().forEach { url ->
            val info = SubUserinfo.parse(
                prefs.getString("subUserinfo_${subSourceId(url)}", null)
                    ?: prefs.getString("subUserinfo", null)) ?: return@forEach
            V41.expiryWarning(info, nowSec)?.let { warn ->
                val key = "expiryWarned_${subSourceId(url)}"
                val today = nowSec / 86400
                if (prefs.getLong(key, 0) != today) {
                    prefs.edit().putLong(key, today).apply()
                    toast(warn)
                    LogStore.add(warn)
                }
            }
        }
    }
    private fun toast(s: String) = Toast.makeText(this, I18n.tr(s), Toast.LENGTH_LONG).show()
}
