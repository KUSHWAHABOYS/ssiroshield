package org.nexus.shield

import org.junit.Assert.*
import org.junit.Test
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.core.util.SecurityUtils
import org.nexus.shield.data.threat.DomainHashes
import org.nexus.shield.data.threat.MalwareDatabase
import org.nexus.shield.domain.engine.apk.ApkFindings
import org.nexus.shield.domain.engine.apk.ApkInspector
import org.nexus.shield.domain.engine.apk.AppFacts
import org.nexus.shield.domain.engine.apk.AppRiskRules
import org.nexus.shield.domain.engine.firewall.DnsPacket
import org.nexus.shield.domain.engine.firewall.SafeDns
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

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

    private fun level(facts: AppFacts) = AppRiskRules.score(facts).first
    private fun perms(vararg names: String) = names.map { "android.permission.$it" }.toSet()

    @Test
    fun ordinaryAppsAreNotCalledDangerous() {
        val messenger = perms("READ_SMS", "INTERNET", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "CALL_PHONE")
        assertEquals("WhatsApp from Play", ThreatLevel.SAFE, level(AppFacts(isSideloaded = false, permissions = messenger)))
        assertEquals("Real bank app", ThreatLevel.SAFE, level(AppFacts(label = "YONO SBI", isSideloaded = false, permissions = messenger)))
        assertEquals("Own app as a file", ThreatLevel.WARNING, level(AppFacts(label = "SSIRO Notes", isSideloaded = true, hasIcon = true, permissions = perms("INTERNET"))))
        assertEquals("Databank is not Bank", ThreatLevel.WARNING, level(AppFacts(label = "Databank Reader", isSideloaded = true, hasIcon = true)))
    }

    @Test
    fun fraudAppsAreCaught() {
        assertEquals("Fake RTO app that reads SMS", ThreatLevel.CRITICAL,
            level(AppFacts(label = "RTO E-Challan", isSideloaded = true, permissions = perms("READ_SMS", "INTERNET"))))
        assertEquals("Fake bank app", ThreatLevel.HIGH, level(AppFacts(label = "SBI Rewardz", isSideloaded = true)))
        assertEquals("Remote control", ThreatLevel.CRITICAL, level(AppFacts(isSideloaded = true, accessibilityOn = true)))
        assertEquals("Known file", ThreatLevel.CRITICAL, level(AppFacts(isSideloaded = true, knownMalware = "X")))
        assertEquals("Spyware copied from old phone", ThreatLevel.HIGH, level(AppFacts(isSideloaded = false, knownSpyware = "X")))
        assertEquals("OTP thief using Telegram", ThreatLevel.CRITICAL,
            level(AppFacts(isSideloaded = true, permissions = perms("RECEIVE_SMS"), findings = ApkFindings(sendsToTelegramBot = true))))
    }

    @Test
    fun apkContentsAreInspected() {
        fun apk(vararg entries: Pair<String, String>): File = File.createTempFile("test", ".apk").apply {
            deleteOnExit()
            ZipOutputStream(outputStream()).use { zip ->
                for ((name, body) in entries) { zip.putNextEntry(ZipEntry(name)); zip.write(body.toByteArray()); zip.closeEntry() }
            }
        }
        val filler = "x".repeat(200_000)
        val clean = ApkInspector.inspect(apk("classes.dex" to "dex\n$filler", "res/a.png" to "png"))
        assertFalse(clean.sendsToTelegramBot || clean.forwardsCalls || clean.isTampered)
        assertNull(clean.hiddenApp)
        assertEquals(64, clean.sha256.length)

        val bad = ApkInspector.inspect(apk("classes.dex" to "dex\n", "classes2.dex" to "$filler https://api.telegram.org/bot12:ab **21*", "assets/data.bin" to "dex\n035"))
        assertTrue(bad.sendsToTelegramBot)
        assertTrue(bad.forwardsCalls)
        assertEquals("assets/data.bin", bad.hiddenApp)

        val broken = File.createTempFile("broken", ".apk").apply { writeText("PK not a zip"); deleteOnExit() }
        assertTrue(ApkInspector.inspect(broken).isTampered)
    }

    @Test
    fun shippedMalwareListIsUsable() {
        val list = MalwareDatabase.parse(File("src/main/assets/malware.tsv").readLines().asSequence())
        assertTrue("${list.size}", list.size > 3000)
        assertTrue(list.keys.all { it.matches(Regex("h:([0-9a-f]{40}|[0-9a-f]{64})|c:[0-9a-f]{40}|p:.+")) })
        // The fingerprint of an empty file must never count as malware
        assertFalse("h:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in list)
    }

    @Test
    fun hostsFilesAreRead() {
        val list = DomainHashes.fromText("# x\n127.0.0.1 localhost\n0.0.0.0 0.0.0.0\n0.0.0.0 ads.example.com # note\n".byteInputStream())
        assertEquals(1, list.size)
        assertTrue("ads.example.com" in list)
    }

    @Test
    fun blockedAnswersAreRecognised() {
        val q = SafeDns.question("evil.example.com")
        fun answer(rcode: Int, authority: Int) = q.copyOf().also { it[2] = 0x81.toByte(); it[3] = rcode.toByte(); it[9] = authority.toByte() }
        assertTrue(SafeDns.isBlocked(SafeDns.QUAD9, answer(3, 0)))
        assertFalse("Simply does not exist", SafeDns.isBlocked(SafeDns.QUAD9, answer(3, 1)))
        fun address(vararg ip: Int) = answer(0, 0).also { it[7] = 1 } +
            byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4) + ip.map { it.toByte() }
        assertTrue(SafeDns.isBlocked(SafeDns.CLOUDFLARE, address(0, 0, 0, 0)))
        assertFalse(SafeDns.isBlocked(SafeDns.CLOUDFLARE, address(93, 184, 1, 1)))
    }
}
