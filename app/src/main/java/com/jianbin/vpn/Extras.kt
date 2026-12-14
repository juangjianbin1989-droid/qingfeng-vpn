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

/** 快捷设置磁贴：点一下打开清风并切换连接 */
class QsTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        val prefs = getSharedPreferences("vpn", Context.MODE_PRIVATE)
        val on = prefs.getBoolean("connectedFlag", false)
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
        if (Build.VERSION.SDK_INT >= 34) {
            val pi = PendingIntent.getActivity(this, 301, intent.setAction("com.jianbin.vpn.TOGGLE"), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            startActivityAndCollapse(pi)
        } else {
            @Suppress("DEPRECATION") startActivityAndCollapse(intent)
        }
    }
}

/** 桌面小组件：显示连接状态，点一下打开并切换 */
class QingFengWidget : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        val prefs = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)
        val on = prefs.getBoolean("connectedFlag", false)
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
                .setAction("com.jianbin.vpn.TOGGLE")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP).putExtra("toggle", true)
            val pi = PendingIntent.getActivity(context, 400 + id, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            views.setOnClickPendingIntent(rootId, pi)
            manager.updateAppWidget(id, views)
        }
    }
}
