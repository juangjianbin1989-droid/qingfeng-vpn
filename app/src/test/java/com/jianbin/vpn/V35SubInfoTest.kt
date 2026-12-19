package com.jianbin.vpn
class V35SubInfoTest {
    @org.junit.Test fun parseRemaining() {
        val info = SubUserinfo.parse(
            "upload=1073741824; download=2147483648; total=10737418240; expire=1893456000")!!
        org.junit.Assert.assertTrue(info.label(1700000000).contains("剩余 7.00 GB"))
        org.junit.Assert.assertFalse(info.isLow())
    }
    @org.junit.Test fun lowRemaining() {
        val info = SubUserinfo.parse("upload=0; download=990; total=1000; expire=0")!!
        org.junit.Assert.assertTrue(info.isLow())
    }
    @org.junit.Test fun unknownWhenMissing() {
        org.junit.Assert.assertNull(SubUserinfo.parse(null))
        org.junit.Assert.assertNull(SubUserinfo.parse(""))
        org.junit.Assert.assertNull(SubUserinfo.parse("garbage"))
    }
}