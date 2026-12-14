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
            label = "清风VPN"
            state = if (on) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            if (Build.VERSION.SDK_INT >= 29) subtitle = if (on) "已连接" else "未连接"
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
