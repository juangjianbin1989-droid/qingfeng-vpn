package com.jianbin.vpn

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.RemoteViews

/** 磁贴/小组件状态（审查#12）：不能只看 connectedFlag 残留值，
 *  sing-box 连接须核心心跳新鲜才算已连接；WireGuard 无心跳文件看 flag+协议 */
private const val WG_HEARTBEAT_FRESH_MS = 120_000L

internal fun externalConnected(context: Context): Boolean {
    val prefs = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)
    if (!prefs.getBoolean("connectedFlag", false)) return false
    return when (prefs.getString("connectedProtocol", null)) {
        // WireGuard 结合主进程 ticker 心跳（wgHeartbeatAt）：主进程被杀后
        // 心跳停，磁贴不再假报已连接；无心跳记录的旧数据保持原行为
        "wireguard" -> {
            val hb = prefs.getLong("wgHeartbeatAt", 0)
            hb == 0L || System.currentTimeMillis() - hb in 0..WG_HEARTBEAT_FRESH_MS
        }
        null -> true // 旧版本无协议记录，保持原行为
        else -> CoreState.read(context)?.isAlive() == true
    }
}

/** 快捷设置磁贴：点一下打开清风并切换连接 */
class QsTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        val on = externalConnected(this)
        qsTile?.apply {
            label = "Nexa VPN"
            state = if (on) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            if (Build.VERSION.SDK_INT >= 29) {
                val node = getSharedPreferences("vpn", MODE_PRIVATE)
                    .getString("connectedNode", "") ?: ""
                subtitle = if (on && node.isNotEmpty()) node else if (on) "已连接" else "未连接"
            }
            updateTile()
        }
    }
    override fun onClick() {
        super.onClick()
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_CLEAR_TOP)
            .putExtra("toggle", true)
            .putExtra(ControlAuth.EXTRA_TOKEN, ControlAuth.token(this))
        if (Build.VERSION.SDK_INT >= 34) {
            val pi = PendingIntent.getActivity(this, 301,
                intent.setAction(ControlAuth.ACTION_TOGGLE),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            startActivityAndCollapse(pi)
        } else {
            intent.setAction(ControlAuth.ACTION_TOGGLE)
            @Suppress("DEPRECATION") startActivityAndCollapse(intent)
        }
    }
}

/** 桌面小组件：显示连接状态，点一下打开并切换 */
class QingFengWidget : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        val prefs = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)
        val on = externalConnected(context)
        val node = prefs.getString("connectedNode", "") ?: ""
        for (id in ids) {
            val layoutId = context.resources.getIdentifier("widget_qingfeng", "layout", context.packageName)
            val statusId = context.resources.getIdentifier("widget_status", "id", context.packageName)
            val nodeId = context.resources.getIdentifier("widget_node", "id", context.packageName)
            val rootId = context.resources.getIdentifier("widget_root", "id", context.packageName)
            if (layoutId == 0 || statusId == 0 || nodeId == 0 || rootId == 0) continue
            val views = RemoteViews(context.packageName, layoutId)
            views.setTextViewText(statusId, if (on) "🟢 已连接" else "⚪ 未连接")
            views.setTextViewText(nodeId, if (on && node.isNotEmpty()) node else "清风 VPN · 点按切换")
            val intent = Intent(context, MainActivity::class.java)
                .setAction(ControlAuth.ACTION_TOGGLE)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP).putExtra("toggle", true)
                .putExtra(ControlAuth.EXTRA_TOKEN, ControlAuth.token(context))
            val pi = PendingIntent.getActivity(context, 400 + id, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            views.setOnClickPendingIntent(rootId, pi)
            manager.updateAppWidget(id, views)
        }
    }
}

/** 订阅定时自动更新（v4.1）：AlarmManager 周期拉取，连接中跳过不冲节点 */
@Suppress("MagicNumber", "CyclomaticComplexMethod", "ReturnCount")
class SubUpdateReceiver : android.content.BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val prefs = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)
        val hours = prefs.getInt("subAutoHours", 0)
        if (hours <= 0) return
        schedule(context, hours)
        if (prefs.getBoolean("connectedFlag", false)) return
        val urls = (prefs.getString("subUrls", "") ?: "").lines()
            .map { it.trim() }.filter { it.startsWith("https://") }
        if (urls.isEmpty()) return
        val pending = goAsync()
        Thread {
            try {
                urls.forEach { url -> runCatching { updateOne(context, url) } }
                prefs.edit().putLong("subUpdatedAt", System.currentTimeMillis()).apply()
            } finally { pending.finish() }
        }.start()
    }
    private fun updateOne(context: Context, url: String) {
        val prefs = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)
        val sourceId = "subscription:" + Integer.toHexString(url.hashCode())
        val conn = java.net.URL(url).openConnection() as java.net.HttpURLConnection
        try {
            conn.connectTimeout = 10000; conn.readTimeout = 20000
            conn.setRequestProperty("User-Agent", AppVersion.UA)
            if (conn.responseCode !in 200..299) return
            conn.getHeaderField("subscription-userinfo")?.let {
                prefs.edit().putString("subUserinfo_$sourceId", it).apply() }
            val body = conn.inputStream.bufferedReader().readText()
            if (body.length > 5 * 1024 * 1024) return
            val (list, _) = ConfigParser.parseAll(body)
            if (list.isEmpty()) return
            val raw = prefs.getString("nodes", "[]") ?: "[]"
            val arr = runCatching { org.json.JSONArray(raw) }
                .getOrDefault(org.json.JSONArray())
            val kept = org.json.JSONArray()
            val oldByName = mutableMapOf<String, org.json.JSONObject>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                if (o.optString("source") == sourceId) oldByName[o.optString("name")] = o
                else kept.put(o)
            }
            list.forEach { n ->
                val old = oldByName[n.name]
                kept.put(org.json.JSONObject()
                    .put("id", old?.optString("id")?.ifEmpty { n.id } ?: n.id)
                    .put("name", n.name).put("endpoint", n.endpoint)
                    .put("config", n.configText)
                    .put("group", old?.optString("group")?.ifEmpty { "订阅" } ?: "订阅")
                    .put("fav", old?.optBoolean("fav") ?: false)
                    .put("remark", old?.optString("remark") ?: "")
                    .put("latency", old?.optLong("latency", -1) ?: -1)
                    .put("latencyAt", old?.optLong("latencyAt", 0) ?: 0)
                    .put("speed", old?.optDouble("speed", 0.0) ?: 0.0)
                    .put("protocol", n.protocol).put("source", sourceId))
            }
            prefs.edit().putString("nodes", kept.toString()).apply()
            CoreLog.init(context); CoreLog.add("订阅定时更新完成：${list.size} 个节点")
        } finally { conn.disconnect() }
    }
    companion object {
        fun schedule(context: Context, hours: Int) {
            val am = context.getSystemService(android.app.AlarmManager::class.java) ?: return
            val pi = PendingIntent.getBroadcast(context, 777,
                Intent(context, SubUpdateReceiver::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            if (hours <= 0) { am.cancel(pi); return }
            am.setInexactRepeating(android.app.AlarmManager.RTC_WAKEUP,
                System.currentTimeMillis() + hours * 3600_000L,
                hours * 3600_000L, pi)
        }
    }
}
