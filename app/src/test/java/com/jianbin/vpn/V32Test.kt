package com.jianbin.vpn
import org.junit.Test
import org.junit.Assert.*
class V32Test {
    @Test fun customEmptyGroupIsEmptyNotAll() {
        val n = NodeConfig("1","a","1.1.1.1:443","{}")
        assertTrue(PolicyGroup("g", GroupType.SELECT).members(listOf(n)).isEmpty())
        assertEquals(1, PolicyGroup("g", GroupType.SELECT, builtin=true).members(listOf(n)).size)
    }
    @Test fun nodeSourceDefaultsEmpty() {
        assertEquals("", NodeConfig("1","a","e","c").source)
    }
}
