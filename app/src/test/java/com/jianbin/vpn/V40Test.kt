package com.jianbin.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class V40Test {
    @Test fun versionCompare() {
        assertTrue(UpdateLogic.isNewer("v4.1", "4.0"))
        assertTrue(UpdateLogic.isNewer("4.0.1", "4.0"))
        assertFalse(UpdateLogic.isNewer("v4.0", "4.0"))
        assertFalse(UpdateLogic.isNewer("v3.9", "4.0"))
        assertFalse(UpdateLogic.isNewer("garbage", "4.0"))
        assertFalse(UpdateLogic.isNewer("", "4.0"))
    }
    @Test fun releaseParse() {
        val r = UpdateLogic.parseRelease(
            """{"tag_name":"v4.1","name":"Nexa v4.1","body":"notes","html_url":"https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v4.1"}""")
        assertEquals("v4.1", r?.tag)
        assertNull(UpdateLogic.parseRelease("""{"tag_name":"","html_url":"https://x"}"""))
        assertNull(UpdateLogic.parseRelease("not json"))
    }
    @Test fun autoCheckDaily() {
        assertTrue(UpdateLogic.shouldAutoCheck(0, 25L * 3600 * 1000))
        assertFalse(UpdateLogic.shouldAutoCheck(100000, 100000 + 3600_000))
        assertTrue(UpdateLogic.shouldAutoCheck(0, 25L * 3600 * 1000))
    }
    @Test fun requestParseMergeCap() {
        val json = """{"connections":[
          {"metadata":{"host":"youtube.com","destinationIP":"1.2.3.4"},"chains":["proxy"],"rule":"DOMAIN-SUFFIX","upload":10,"download":20},
          {"metadata":{"host":"","destinationIP":"223.5.5.5"},"chains":["direct"],"rule":"","upload":1,"download":2},
          {"metadata":{},"chains":[],"rule":"","upload":0,"download":0}]}"""
        val list = RequestEntry.fromClashJson(json, 1000)
        assertEquals(2, list.size)
        assertEquals("proxy", list[0].action)
        assertEquals("direct", list[1].action)
        val merged = RequestEntry.merge(list, list, cap = 1)
        assertEquals(1, merged.size)
        val round = RequestEntry.parse(list[0].serialize())
        assertEquals("youtube.com", round?.host)
        assertNull(RequestEntry.parse("bad"))
        assertTrue(RequestEntry.fromClashJson("{}", 0).isEmpty())
    }
    @Test fun i18nCore() {
        I18n.lang = "zh"; assertEquals("首页", I18n.tr("首页"))
        I18n.lang = "en"; assertEquals("Home", I18n.tr("首页"))
        I18n.lang = "ru"; assertTrue(I18n.tr("首页").isNotBlank())
        assertFalse(I18n.tr("首页").contains("首"))
        I18n.lang = "ar"; assertFalse(I18n.tr("设置").contains("设"))
        I18n.lang = "zh"
    }
}
