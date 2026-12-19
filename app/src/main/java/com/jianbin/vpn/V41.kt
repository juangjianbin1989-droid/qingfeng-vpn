package com.jianbin.vpn

import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import java.net.NetworkInterface

/** v4.1 纯逻辑：深链接/剪贴板分类/订阅错误人话/选最快防抖/二维码/局域网IP */
@Suppress("ReturnCount", "MagicNumber")
object V41 {
    /** nexa://install-config?url= / clash://install-config?url= / nexa://import?url=
     *  返回订阅URL；nexa://add?link= 返回节点链接（以 link: 前缀区分） */
    fun parseDeepLink(uri: String): String? {
        val u = runCatching { java.net.URI(uri.trim()) }.getOrNull() ?: return null
        val scheme = u.scheme?.lowercase() ?: return null
        if (scheme !in listOf("nexa", "clash", "clashmeta")) return null
        val q = (u.rawQuery ?: "").split("&").mapNotNull {
            val kv = it.split("=", limit = 2)
            if (kv.size == 2) kv[0].lowercase() to
                java.net.URLDecoder.decode(kv[1], "UTF-8") else null
        }.toMap()
        q["url"]?.takeIf { it.startsWith("http://") || it.startsWith("https://") }
            ?.let { return it }
        q["link"]?.takeIf { it.contains("://") }?.let { return "link:$it" }
        // nexa://https://... 直贴形式
        val rest = uri.trim().substringAfter("://")
        if (rest.startsWith("https://") || rest.startsWith("http://")) return rest
        return null
    }

    enum class ClipKind { SUB_URL, NODE_LINK, WG_CONFIG, UNKNOWN }
    @Suppress("CyclomaticComplexMethod")
    fun classifyClipboard(text: String): ClipKind {
        val t = text.trim()
        val lower = t.lowercase()
        return when {
            lower.contains("[interface]") && lower.contains("privatekey") ->
                ClipKind.WG_CONFIG
            // 链接夹在文字里也算节点（离线导入），不要求行首
            listOf("vless://", "vmess://", "trojan://", "ss://", "hysteria2://",
                "hy2://", "tuic://", "anytls://", "shadowtls://", "shadow-tls://",
                "socks5://", "socks://").any { lower.contains(it) } ->
                ClipKind.NODE_LINK
            // Clash YAML / Surge 文本 / sing-box JSON：都是离线配置
            t.contains("proxies:") || t.contains("[Proxy]") ||
                t.contains("\"outbounds\"") -> ClipKind.NODE_LINK
            // 整段 base64 订阅内容：交给解析器验，解不出再报错
            t.length >= 40 && t.replace("\\s".toRegex(), "")
                .matches(Regex("[A-Za-z0-9+/=_-]+")) -> ClipKind.NODE_LINK
            // http(s) 带 @ 是代理节点链接；单行无 @ 才是订阅 URL
            (lower.startsWith("https://") || lower.startsWith("http://")) &&
                t.substringAfter("://").substringBefore("/").contains("@") ->
                ClipKind.NODE_LINK
            (lower.startsWith("https://") || lower.startsWith("http://")) &&
                !t.contains("\n") -> ClipKind.SUB_URL
            else -> ClipKind.UNKNOWN
        }
    }

    /** 订阅更新失败分因人话提示（学习笔记：401/403/404/429/超时分开说） */
    fun subErrorHuman(msg: String?): String {
        val m = msg ?: ""
        return when {
            m.contains("401") || m.contains("403") ->
                "订阅被服务器拒绝（401/403）：链接可能已过期或被重置，去机场后台重新复制订阅链接"
            m.contains("404") -> "订阅链接不存在（404）：链接已失效，重新复制一条"
            m.contains("429") -> "请求太频繁（429）：等几分钟再更新"
            m.contains("超时") || m.contains("timeout", true) ->
                "拉取超时：网络问题，或订阅链接需要开代理才能打开，换一种网络试试"
            m.contains("UnknownHost") || m.contains("Unable to resolve") ->
                "域名解析失败：DNS 被污染或没网，换网络或开代理再试"
            m.contains("过大") -> "订阅内容过大，已拒绝（防异常文件）"
            m.contains("没识别") -> "订阅里没识别到节点：链接可能不是订阅链接"
            else -> "拉取失败：$m"
        }
    }

    /** 订阅链接打码显示（防截图泄漏）：只留域名 */
    fun maskUrl(url: String): String {
        val host = runCatching { java.net.URI(url).host }.getOrNull()
        return if (host != null) "https://$host/••••••" else "••••••"
    }

    /** 选最快防抖：新节点须快 >30ms 且 >20% 才切换（学习笔记 Hiddify）；
     *  最稳定模式：当前可用就不换，挂了才换 */
    fun shouldSwitch(currentMs: Long, candidateMs: Long, stableMode: Boolean): Boolean {
        if (candidateMs < 0) return false
        if (currentMs < 0) return true
        if (stableMode) return false
        return candidateMs < currentMs - 30 && candidateMs < currentMs * 0.8
    }

    fun qrBitmap(text: String, size: Int = 640): Bitmap? = runCatching {
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
        val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.RGB_565)
        for (x in 0 until size) for (y in 0 until size)
            bmp.setPixel(x, y, if (matrix[x, y]) Color.BLACK else Color.WHITE)
        bmp
    }.getOrNull()

    /** 本机局域网 IPv4（局域网共享显示用） */
    fun lanIp(): String? = runCatching {
        NetworkInterface.getNetworkInterfaces().toList()
            .filter { it.isUp && !it.isLoopback }
            .flatMap { it.inetAddresses.toList() }
            .firstOrNull { it is java.net.Inet4Address && it.isSiteLocalAddress }
            ?.hostAddress
    }.getOrNull()

    /** 到期/流量提醒判定：到期<=3天或剩余<=10% */
    fun expiryWarning(info: SubUserinfo.Info, nowSec: Long): String? {
        val days = if (info.expireSec > 0) (info.expireSec - nowSec) / 86400 else Long.MAX_VALUE
        return when {
            info.expireSec in 1 until nowSec -> "订阅已到期，去机场续费后更新订阅"
            days in 0..3 -> "订阅 ${days} 天后到期，记得续费"
            info.isLow() -> "订阅流量只剩不到 10%，记得续费/加量"
            else -> null
        }
    }
}
