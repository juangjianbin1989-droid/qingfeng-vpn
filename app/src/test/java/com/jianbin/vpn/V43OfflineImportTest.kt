package com.jianbin.vpn

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class V43OfflineImportTest {
    private val vless =
        "vless://11111111-2222-3333-4444-555555555555@jp.example.com:2096" +
            "?security=tls&type=ws&host=jp.example.com&path=%2Fabc#JP"

    @Test fun embeddedLinkInChatTextParses() {
        val nodes = ConfigParser.parseMany("节点给你：$vless 复制到软件导入")
        assertEquals(1, nodes.size)
        assertEquals("vless", nodes[0].protocol)
    }

    @Test fun markdownLinkParses() {
        val nodes = ConfigParser.parseMany("1. [日本节点]($vless)")
        assertEquals(1, nodes.size)
    }

    @Test fun base64SubscriptionContentParsesOffline() {
        val b64 = Base64.getEncoder().encodeToString(vless.toByteArray())
        assertEquals(1, ConfigParser.parseMany(b64).size)
        assertEquals(V41.ClipKind.NODE_LINK, V41.classifyClipboard(b64))
    }

    @Test fun clipboardClassifyOfflineKinds() {
        assertEquals(V41.ClipKind.NODE_LINK,
            V41.classifyClipboard("看这个 $vless"))
        assertEquals(V41.ClipKind.NODE_LINK,
            V41.classifyClipboard("https://user:pass@proxy.example.com:8443#HK"))
        assertEquals(V41.ClipKind.NODE_LINK,
            V41.classifyClipboard("[Proxy]\nJP = vless, jp.example.com, 2096"))
        assertEquals(V41.ClipKind.SUB_URL,
            V41.classifyClipboard("HTTPS://sub.example.com/link/abc"))
        assertEquals(V41.ClipKind.UNKNOWN, V41.classifyClipboard("hello world"))
    }

    @Test fun qrDecodeWithHintsAndInvert() {
        val size = 400
        val matrix = QRCodeWriter().encode(vless, BarcodeFormat.QR_CODE, size, size)
        // 反色图（白码黑底）：普通解码失败，invert 后应解出
        val pixels = IntArray(size * size) { i ->
            if (matrix[i % size, i / size]) 0xFFFFFFFF.toInt() else 0xFF000000.toInt()
        }
        val source = RGBLuminanceSource(size, size, pixels)
        val hints = mapOf(
            DecodeHintType.TRY_HARDER to true,
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))
        val reader = MultiFormatReader().apply { setHints(hints) }
        val decoded = listOf(
            { reader.decode(BinaryBitmap(HybridBinarizer(source))).text },
            { reader.decode(BinaryBitmap(GlobalHistogramBinarizer(source))).text },
            { reader.decode(BinaryBitmap(HybridBinarizer(source.invert()))).text }
        ).firstNotNullOfOrNull { runCatching(it).getOrNull() }
        assertEquals(vless, decoded)
        assertTrue(ConfigParser.parseMany(decoded!!).isNotEmpty())
    }
}
