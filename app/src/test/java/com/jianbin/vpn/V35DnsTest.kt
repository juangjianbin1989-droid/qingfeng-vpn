package com.jianbin.vpn
class V35DnsTest {
    @org.junit.Test fun wildcardHostsAndDoq() {
        org.junit.Assert.assertNull(
            DnsValidate.validateHostsEntry("*.weixin.com", "119.29.29.29"))
        org.junit.Assert.assertNull(DnsValidate.validateDoh("quic://dns.alidns.com"))
        val pn = ProxyNode(name="t", protocol="vless", server="example.com", port=443,
            uuid="11111111-2222-3333-4444-555555555555", security="tls", sni="example.com")
        val json = SingBoxConfig.build(pn, ProxyMode.RULE, emptyList(),
            DnsOptions(doh = "quic://dns.alidns.com",
                hosts = mapOf("*.weixin.com" to "119.29.29.29")),
            mixedUser = "u", mixedPassword = "p")
        org.junit.Assert.assertTrue(json.contains("weixin.com"))
        org.junit.Assert.assertTrue(json.contains("domain_suffix"))
        org.junit.Assert.assertTrue(json.contains("\"quic\""))
    }
}
