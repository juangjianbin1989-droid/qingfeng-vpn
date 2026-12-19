package com.jianbin.vpn
class V35ModeTest {
    private fun nodes() = listOf(
        NodeConfig("a","A","h:443","c",latencyMs=300,latencyAt=System.currentTimeMillis()),
        NodeConfig("b","B","h:443","c",latencyMs=50,latencyAt=System.currentTimeMillis()))
    @org.junit.Test fun fourBuiltinsExist() {
        val names = PolicyGroups.builtins.map { it.name }
        org.junit.Assert.assertTrue(names.containsAll(
            listOf("单独选节点","智能选择","延迟选择","手动选择")))
    }
    @org.junit.Test fun smartAndLatencyPickFastest() {
        org.junit.Assert.assertEquals("B",
            PolicyGroup("智能选择", GroupType.SMART, builtin=true).resolve(nodes(), "a")?.name)
        org.junit.Assert.assertEquals("B",
            PolicyGroup("延迟选择", GroupType.URL_TEST, builtin=true).resolve(nodes(), "a")?.name)
    }
    @org.junit.Test fun manualAndSinglePickSelected() {
        org.junit.Assert.assertEquals("A",
            PolicyGroup("手动选择", GroupType.SELECT, builtin=true).resolve(nodes(), "a")?.name)
        org.junit.Assert.assertEquals("A",
            PolicyGroup("单独选节点", GroupType.SELECT, builtin=true).resolve(nodes(), "a")?.name)
    }
    @org.junit.Test fun presetProxyDomainsCover() {
        val d = SingBoxConfig.PRESET_PROXY_DOMAINS
        org.junit.Assert.assertTrue(d.containsAll(listOf(
            "youtube.com","x.com","telegram.org","instagram.com",
            "facebook.com","github.com","google.com")))
    }
    @org.junit.Test fun ruleModeConfigHasPresetAndCnDirect() {
        val pn = ProxyNode(name="t", protocol="vless", server="example.com", port=443,
            uuid="11111111-2222-3333-4444-555555555555", security="tls", sni="example.com")
        val json = SingBoxConfig.build(pn, ProxyMode.RULE, emptyList(),
            mixedUser="u", mixedPassword="p")
        org.junit.Assert.assertTrue(json.contains("youtube.com"))
        org.junit.Assert.assertTrue(json.contains("geosite-cn"))
        org.junit.Assert.assertTrue(json.contains("geoip-cn"))
        val global = SingBoxConfig.build(pn, ProxyMode.GLOBAL, emptyList(),
            mixedUser="u", mixedPassword="p")
        org.junit.Assert.assertFalse(global.contains("geosite-cn"))
    }
}