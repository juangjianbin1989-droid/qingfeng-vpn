package com.jianbin.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** v4.2：节点分类/评分/只看可用、内置规则包、诊断判定。 */
class V45Test {
    private val now = 1_800_000_000_000L

    private fun node(
        name: String,
        latency: Long = -1,
        latencyAt: Long = 0,
        protocol: String = "vless",
        endpoint: String = "example.com:443",
        speed: Double = 0.0,
        group: String = "订阅"
    ) = NodeConfig(
        id = name, name = name, endpoint = endpoint, configText = "{}",
        latencyMs = latency, group = group, speedMbps = speed,
        protocol = protocol, latencyAt = latencyAt
    )

    @Test fun regionFromChineseEnglishFlagAndHost() {
        assertEquals("日本", NodeInsights.regionOf(node("日本·东京 01")).name)
        assertEquals("JP", NodeInsights.regionOf(node("JP Tokyo 02")).code)
        assertEquals("美国", NodeInsights.regionOf(node("🇺🇸 洛杉矶")).name)
        assertEquals("台湾", NodeInsights.regionOf(node("台北 02")).name)
        assertEquals("新加坡", NodeInsights.regionOf(node("SG-01")).name)
        assertEquals("日本",
            NodeInsights.regionOf(node("节点A", endpoint = "jp01.example.com:443")).name)
        assertEquals("其他", NodeInsights.regionOf(node("神秘节点")).name)
        // 随机域名子串不能误判：example 含 le 不是地区，japanx 不是独立代码
        assertEquals("其他",
            NodeInsights.regionOf(node("节点B", endpoint = "japanx.example.com:443")).name)
    }

    @Test fun categoriesOrderedWithCounts() {
        val nodes = listOf(
            node("美国 01"), node("日本 01"), node("日本 02"), node("神秘"))
        val cats = NodeInsights.categories(nodes)
        assertEquals(listOf("日本" to 2, "美国" to 1, "其他" to 1),
            cats.map { it.first.name to it.second })
    }

    @Test fun scoreByLatencySpeedAndFreshness() {
        val fast = node("日本", latency = 80, latencyAt = now)
        val mid = node("美国", latency = 250, latencyAt = now)
        val slow = node("德国", latency = 1200, latencyAt = now)
        assertTrue(NodeInsights.score(fast, now) > NodeInsights.score(mid, now))
        assertTrue(NodeInsights.score(mid, now) > NodeInsights.score(slow, now))
        assertTrue(NodeInsights.score(fast, now) in 9.0..10.0)
        // 未测 0 分显示未测；测过超时 1 分
        assertEquals(0.0, NodeInsights.score(node("未测"), now), 0.001)
        assertEquals("未测", NodeInsights.scoreLabel(node("未测"), now))
        assertEquals(1.0,
            NodeInsights.score(node("超时", latencyAt = now), now), 0.001)
        // 过期延迟扣分且状态为过期
        val stale = node("过期", latency = 80,
            latencyAt = now - SpeedMath.LATENCY_FRESH_MS - 1)
        assertEquals(NodeInsights.Status.STALE, NodeInsights.status(stale, now))
        assertTrue(NodeInsights.score(stale, now) < NodeInsights.score(fast, now))
        // 高下载速度小幅加分，封顶 10
        val speedy = node("快", latency = 30, latencyAt = now, speed = 200.0)
        assertTrue(NodeInsights.score(speedy, now) <= 10.0)
    }

    @Test fun onlyAvailableFilterKeepsSelected() {
        val ok = node("日本可用", latency = 100, latencyAt = now)
        val timeout = node("美国超时", latencyAt = now)
        val untested = node("韩国未测")
        val stale = node("台湾过期", latency = 90,
            latencyAt = now - SpeedMath.LATENCY_FRESH_MS - 1)
        val all = listOf(ok, timeout, untested, stale)
        val shown = NodeInsights.filter(all, "全部地区", true, selectedId = null, now)
        assertEquals(listOf(ok), shown)
        // 选中节点始终保留，免得找不到正在用的
        val withSel = NodeInsights.filter(all, "全部地区", true, timeout.id, now)
        assertEquals(setOf(ok.id, timeout.id), withSel.map { it.id }.toSet())
        // 地区 + 只看可用叠加
        val jp = NodeInsights.filter(all, "日本", true, null, now)
        assertEquals(listOf(ok), jp)
        val usAll = NodeInsights.filter(all, "美国", false, null, now)
        assertEquals(listOf(timeout), usAll)
    }

    @Test fun sortByScoreAndQuickNodes() {
        val a = node("A", latency = 300, latencyAt = now)
        val b = node("B", latency = 90, latencyAt = now)
        val c = node("C", latencyAt = now)
        assertEquals(listOf(b, a, c),
            NodeInsights.sortByScore(listOf(a, c, b), now))
        assertEquals(listOf(b, a),
            NodeInsights.quickNodes(listOf(a, c, b), 3, now))
    }

    @Test fun builtinRulePacksExpandAndToggle() {
        val all = BuiltinRulePacks.rules(BuiltinRulePacks.defaultEnabled())
        // 中国直连常开：geosite/geoip 两条
        assertTrue(all.any { it.type == RuleType.GEOSITE_CN &&
            it.action == RuleAction.DIRECT })
        assertTrue(all.any { it.type == RuleType.GEOIP_CN })
        // AI/流媒体/社交默认开
        assertTrue(all.any { it.value == "chatgpt.com" &&
            it.action == RuleAction.PROXY })
        assertTrue(all.any { it.value == "youtube.com" })
        assertTrue(all.any { it.value == "telegram.org" })
        // 关掉 AI 包后 chatgpt 不再由内置包产生，中国直连仍在
        val noAi = BuiltinRulePacks.rules(setOf("streaming", "social"))
        assertFalse(noAi.any { it.value == "chatgpt.com" })
        assertTrue(noAi.any { it.type == RuleType.GEOSITE_CN })
        // 广告包不重复展开（走 adBlock 开关），但包本身有域名
        assertFalse(all.any { it.action == RuleAction.REJECT })
        assertTrue((BuiltinRulePacks.pack("ads")?.count ?: 0) > 20)
        // 规则包域名全部合法
        BuiltinRulePacks.packs.filter { it.key != "china" }.forEach { pack ->
            pack.domains.forEach { d ->
                assertEquals("$d 应合法", null,
                    ProxyRule.validate(RuleType.DOMAIN_SUFFIX, d))
            }
        }
    }

    @Test fun presetDomainsCanBeTurnedOffInConfig() {
        val pn = ProxyNode("vless", "n", "example.com", 443,
            uuid = "11111111-1111-4111-8111-111111111111")
        val withPreset = SingBoxConfig.build(pn, ProxyMode.RULE, emptyList())
        assertTrue(withPreset.contains("youtube.com"))
        val packRules = BuiltinRulePacks.rules(setOf("ai"))
        val noPreset = SingBoxConfig.build(
            pn, ProxyMode.RULE, packRules, presetProxyDomains = emptyList())
        assertTrue(noPreset.contains("chatgpt.com"))
        assertFalse("关掉流媒体包后 youtube 不应再出现",
            noPreset.contains("youtube.com"))
    }

    @Test fun diagnosticsFindsProblemsAndSummary() {
        val bad = Diagnostics.evaluate(Diagnostics.Input(
            hasNetwork = false, networkValidated = false, networkLabel = "无网络",
            vpnAuthorized = false, connected = false, connecting = false,
            coreAlive = false, nodeCount = 0, selectedNodeName = null,
            selectedStatus = null, batteryWhitelisted = false,
            privateDnsMode = "hostname", encryptedDns = false,
            autoRecovery = false, legacyDevice = true, modeLabel = "智能分流"))
        assertTrue(bad.any { it.level == Diagnostics.Level.FAIL &&
            it.title == "网络" })
        assertTrue(bad.any { it.level == Diagnostics.Level.FAIL &&
            it.title == "节点" })
        assertTrue(Diagnostics.summary(bad).contains("问题"))
        assertTrue(Diagnostics.report(bad).contains("电池白名单"))

        val good = Diagnostics.evaluate(Diagnostics.Input(
            hasNetwork = true, networkValidated = true, networkLabel = "WiFi",
            vpnAuthorized = true, connected = true, connecting = false,
            coreAlive = true, nodeCount = 10, selectedNodeName = "日本 01",
            selectedStatus = NodeInsights.Status.AVAILABLE,
            batteryWhitelisted = true, privateDnsMode = "opportunistic",
            encryptedDns = true, autoRecovery = true,
            legacyDevice = false, modeLabel = "智能分流"))
        assertTrue(good.all { it.level == Diagnostics.Level.OK })
        assertEquals("全部正常", Diagnostics.summary(good))
    }
    @Test fun externalIpParsers() {
        assertEquals("1.2.3.4", ExternalIp.parseTrace("fl=1\nip=1.2.3.4\nloc=JP"))
        assertNull(ExternalIp.parseTrace("loc=JP"))
        assertNull(ExternalIp.parseTrace("ip=not-an-ip"))
        assertEquals("5.6.7.8", ExternalIp.parseJson("{\"ip\":\"5.6.7.8\"}"))
        assertEquals("5.6.7.8 · Japan · Example ISP",
            ExternalIp.parseJson(
                "{\"ip\":\"5.6.7.8\",\"country_name\":\"Japan\",\"org\":\"Example ISP\"}"))
        assertEquals("9.9.9.9 · China",
            ExternalIp.parseJson("{\"query\":\"9.9.9.9\",\"country\":\"China\"}"))
        assertNull(ExternalIp.parseJson("{\"error\":true}"))
        assertNull(ExternalIp.parseJson("not json"))
        assertTrue(ExternalIp.isIp("2001:db8::1"))
        assertFalse(ExternalIp.isIp(""))
    }
    @Test fun logFilterCategoriesAndColor() {
        assertEquals("通用", LogFilter.categoryOf("连接成功"))
        assertEquals("网络切换", LogFilter.categoryOf("网络已恢复"))
        assertEquals("DHCP", LogFilter.categoryOf("DHCP 租约更新"))
        assertEquals("脚本异常", LogFilter.categoryOf("脚本执行失败"))
        assertEquals("脚本输出", LogFilter.categoryOf("脚本输出 hello"))
        val lines = listOf("连接成功", "网络切换到WiFi", "DHCP 更新")
        assertEquals(listOf("连接成功"),
            LogFilter.filter(lines, setOf("通用")))
        assertTrue(LogFilter.isAbnormal("连接失败：超时"))
        assertFalse(LogFilter.isAbnormal("连接成功"))
    }
    @Test fun textEditRulesAndGroups() {
        val rules = listOf(
            ProxyRule(RuleType.DOMAIN_SUFFIX, "example.com", RuleAction.DIRECT),
            ProxyRule(RuleType.DOMAIN_KEYWORD, "video", RuleAction.PROXY, "智能选择"))
        val (parsed, bad) = TextEdit.parseRules(TextEdit.rulesToText(rules))
        assertEquals(rules, parsed); assertTrue(bad.isEmpty())
        val (_, bad2) = TextEdit.parseRules("域名后缀,ok.com,直连\n乱写一行")
        assertEquals(listOf(2), bad2)
        val groups = listOf(PolicyGroup("我的组", GroupType.URL_TEST,
            listOf("日本1", "美国1")))
        val (g2, gb) = TextEdit.parseGroups(TextEdit.groupsToText(groups))
        assertEquals(groups, g2); assertTrue(gb.isEmpty())
    }
}
