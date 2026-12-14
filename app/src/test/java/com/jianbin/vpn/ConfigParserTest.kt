package com.jianbin.vpn

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class ConfigParserTest {
    private val cfg = """
        # 日本-01
        [Interface]
        PrivateKey = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=
        Address = 10.0.0.2/32
        DNS = 1.1.1.1
        [Peer]
        PublicKey = bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=
        Endpoint = jp1.example.com:51820
        AllowedIPs = 0.0.0.0/0
    """.trimIndent()

    @Test fun parseSingle() {
        val list = ConfigParser.parseMany(cfg)
        assertEquals(1, list.size)
        assertEquals("日本-01", list[0].name)
        assertEquals("jp1.example.com:51820", list[0].endpoint)
    }

    @Test fun parseMultiple() {
        val list = ConfigParser.parseMany(cfg + "\n" + cfg.replace("jp1", "jp2").replace("日本-01", "日本-02"))
        assertEquals(2, list.size)
        assertEquals("日本-02", list[1].name)
    }

    @Test fun parseBase64Subscription() {
        val b64 = Base64.getEncoder().encodeToString(cfg.toByteArray())
        assertEquals(1, ConfigParser.parseMany(b64).size)
    }

    @Test fun emptyAndGarbage() {
        assertTrue(ConfigParser.parseMany("").isEmpty())
        assertTrue(ConfigParser.parseMany("hello world not a config").isEmpty())
        assertTrue(ConfigParser.parseMany("[Interface]\nAddress=10.0.0.2/32").isEmpty()) // no PrivateKey/Endpoint
    }

    @Test fun endpointParsing() {
        assertEquals("jp1.example.com" to 51820, ConfigParser.endpointHostPort("jp1.example.com:51820"))
        assertEquals("2001:db8::1" to 51820, ConfigParser.endpointHostPort("[2001:db8::1]:51820"))
        assertNull(ConfigParser.endpointHostPort("noport"))
        assertNull(ConfigParser.endpointHostPort("host:99999"))
        assertNull(ConfigParser.endpointHostPort("host:abc"))
    }
}
