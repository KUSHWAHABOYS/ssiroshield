package org.nexus.shield

import org.junit.Assert.*
import org.junit.Test
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.core.util.SecurityUtils
import org.nexus.shield.data.threat.DomainHashes
import org.nexus.shield.domain.engine.apk.AppFacts
import org.nexus.shield.domain.engine.apk.AppRiskRules
import org.nexus.shield.domain.engine.firewall.DnsPacket

class CoreRulesTest {

    /** IPv4/UDP packet from 10.111.222.1:40000 to 10.111.222.2:53 asking for [domain]. */
    private fun queryPacket(domain: String): ByteArray {
        val question = domain.split('.').flatMap { listOf(it.length.toByte()) + it.toByteArray().toList() } +
            listOf<Byte>(0, 0, 1, 0, 1)
        val dns = byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) + question.toByteArray()
        val total = 28 + dns.size
        return byteArrayOf(
            0x45, 0, 0, total.toByte(), 0, 0, 0, 0, 64, 17, 0, 0, 10, 111, -34, 1, 10, 111, -34, 2,
            (40000 shr 8).toByte(), 40000.toByte(), 0, 53, 0, (8 + dns.size).toByte(), 0, 0
        ) + dns
    }

    private fun assertValidReply(reply: ByteArray) {
        assertEquals("IP checksum", 0, DnsPacket.checksum(reply, 0, 20, 0))
        assertEquals(reply.size, ((reply[2].toInt() and 255) shl 8) or (reply[3].toInt() and 255))
        assertArrayEquals(byteArrayOf(10, 111, -34, 2, 10, 111, -34, 1), reply.copyOfRange(12, 20))
        assertEquals(53, reply[21].toInt())
        assertEquals(40000, ((reply[22].toInt() and 255) shl 8) or (reply[23].toInt() and 255))
        var pseudo = 17 + reply.size - 20
        for (i in 12 until 20 step 2) pseudo += ((reply[i].toInt() and 255) shl 8) or (reply[i + 1].toInt() and 255)
        assertEquals("UDP checksum", 0, DnsPacket.checksum(reply, 20, reply.size, pseudo))
    }

    @Test
    fun dnsQueryIsParsedAndAnswered() {
        val packet = queryPacket("Evil.Example.com")
        val query = DnsPacket.parse(packet + ByteArray(50), packet.size)!!
        assertEquals("evil.example.com", query.domain)

        val blocked = DnsPacket.nxDomain(query)
        assertValidReply(blocked)
        assertEquals(0x12, blocked[28].toInt())
        assertEquals(3, blocked[31].toInt() and 0xF)

        assertValidReply(DnsPacket.reply(query, query.dns + ByteArray(7)))
    }

    @Test
    fun brokenPacketsAreIgnored() {
        val packet = queryPacket("a.com")
        for (n in 0 until packet.size) DnsPacket.parse(packet.copyOf(n), n)
        assertNull(DnsPacket.parse(packet, 30))
    }

    @Test
    fun domainRules() {
        assertEquals("example.com", SecurityUtils.cleanDomain("https://www.Example.com/page"))
        assertNull(SecurityUtils.cleanDomain("hello world"))
        assertTrue(SecurityUtils.matchesDomain("a.b.evil.com", setOf("evil.com")))
        assertFalse(SecurityUtils.matchesDomain("notevil.com", setOf("evil.com")))
    }

    @Test
    fun domainListRoundTrip() {
        val list = DomainHashes.fromText("# note\nBad.com\nevil.xyz\n".byteInputStream())
        val copy = DomainHashes.fromBytes(list.toBytes())
        assertEquals(2, copy.size)
        assertTrue("bad.com" in copy)
        assertFalse("good.com" in copy)
    }

    private fun app(sideloaded: Boolean, vararg permissions: String, accessibilityOn: Boolean = false) = AppRiskRules.score(
        AppFacts(false, sideloaded, null, permissions.map { "android.permission.$it" }.toSet(), accessibilityOn, accessibilityOn, false)
    ).first

    @Test
    fun appRisk() {
        val sms = arrayOf("READ_SMS", "INTERNET", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES")
        assertEquals("WhatsApp from Play", ThreatLevel.SAFE, app(false, *sms))
        assertEquals("OTP stealer APK", ThreatLevel.HIGH, app(true, "READ_SMS", "INTERNET"))
        assertEquals("Remote control APK", ThreatLevel.CRITICAL, app(true, accessibilityOn = true))
        assertEquals("Plain sideloaded app", ThreatLevel.WARNING, app(true, "INTERNET"))
    }
}
