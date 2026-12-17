package org.nexus.shield

import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.domain.engine.firewall.SafeDns
import org.nexus.shield.domain.engine.url.LiveLinkChecker
import org.nexus.shield.domain.engine.url.UrlSecurityAnalyzer

class UrlSecurityAnalyzerTest {

    private lateinit var analyzer: UrlSecurityAnalyzer

    @Before
    fun setUp() {
        val blocklist = setOf(
            "known-malware-domain.xyz",
            "fake-upi-portal.com"
        )
        analyzer = UrlSecurityAnalyzer(localThreatBlocklist = blocklist)
    }

    @Test
    fun testVerifiedThreatIntelligenceBlocklistMatch() {
        val report = analyzer.analyzeUrl("https://known-malware-domain.xyz/download")
        assertEquals(ThreatLevel.CRITICAL, report.threatLevel)
        assertTrue(report.riskScore >= 95)
        assertTrue(report.indicators.any { it.id == "THREAT_INTEL_MATCH" })
    }

    @Test
    fun testBareIpHostPhishing() {
        val report = analyzer.analyzeUrl("http://185.220.101.5/sbi/login.html")
        assertTrue(report.isIpHost)
        assertTrue(report.riskScore >= 50)
        assertTrue(report.indicators.any { it.id == "IP_HOST_ADDRESS" })
        assertTrue(report.indicators.any { it.id == "BRAND_IMPERSONATION" })
    }

    @Test
    fun testPunycodeAndHomoglyphSpoofing() {
        // Punycode xn-- domain
        val punycodeReport = analyzer.analyzeUrl("https://xn--sbi-8ka.com")
        assertTrue(punycodeReport.hasPunycode)
        assertTrue(punycodeReport.indicators.any { it.id == "HOMOGLYPH_PUNYCODE_SPOOF" })

        // Cyrillic spoof of 'sbi' using Cyrillic 'і' (U+0456)
        val cyrillicReport = analyzer.analyzeUrl("https://sb\u0456.co.in")
        assertTrue(cyrillicReport.hasPunycode)
        assertTrue(cyrillicReport.indicators.any { it.id == "HOMOGLYPH_PUNYCODE_SPOOF" })
    }

    @Test
    fun testSuspiciousTldAndPhishingKeywords() {
        val report = analyzer.analyzeUrl("https://sbi-yono-kyc-update.xyz/login")
        assertEquals("xyz", report.suspiciousTld)
        assertTrue(report.matchedPhishingKeywords.contains("kyc"))
        assertEquals(ThreatLevel.CRITICAL, report.threatLevel)
        assertTrue(report.riskScore >= 75)
    }

    @Test
    fun testMisleadingSubdomainBrandImpersonation() {
        // Attacker puts official brand in subdomain while actual domain is evil-host.top
        val report = analyzer.analyzeUrl("https://onlinesbi.sbi.co.in.evil-host.top/verify")
        assertTrue(report.indicators.any { it.id == "BRAND_IMPERSONATION" })
        assertTrue(report.indicators.any { it.id == "SUSPICIOUS_TLD" })
        assertEquals(ThreatLevel.CRITICAL, report.threatLevel)
    }

    @Test
    fun testUrlShortenerMasking() {
        val report = analyzer.analyzeUrl("https://bit.ly/claim-cashback-now")
        assertTrue(report.indicators.any { it.id == "URL_SHORTENER_MASK" })
        assertTrue(report.riskScore >= 20)
    }

    @Test
    fun testLegitimateBankingDomainIsNotFlagged() {
        val report = analyzer.analyzeUrl("https://onlinesbi.sbi")
        assertEquals(ThreatLevel.SAFE, report.threatLevel)
        assertEquals(0, report.riskScore)
        assertTrue(report.indicators.any { it.id == "TRUSTED_DOMAIN_MATCH" })
    }

    @Test
    fun testLegitimateHdfcBankDomain() {
        val report = analyzer.analyzeUrl("https://www.hdfcbank.com/personal/ways-to-bank")
        assertEquals(ThreatLevel.SAFE, report.threatLevel)
        assertEquals(0, report.riskScore)
    }

    @Test
    fun decoyBeforeAtSignIsNotTrusted() {
        for (url in listOf("https://sbi.co.in@evil.com", "https://sbi.co.in:x@evil.com/a", "https://evil.com\\@sbi.co.in")) {
            val report = analyzer.analyzeUrl(url)
            assertEquals(url, "evil.com", report.canonicalDomain)
            assertNotEquals(url, ThreatLevel.SAFE, report.threatLevel)
        }
    }

    @Test
    fun officialBankInDomainsAreSafe() {
        for (url in listOf("https://sbi.bank.in/web", "https://hdfc.bank.in", "https://uidai.gov.in"))
            assertEquals(url, ThreatLevel.SAFE, analyzer.analyzeUrl(url).threatLevel)
    }

    @Test
    fun ordinarySitesAreNotFlagged() {
        for (url in listOf(
            "https://timesofindia.indiatimes.com/business/sbi-profit-rises/1", "https://taxis.com", "https://bobsled.org",
            "https://www.drishtiias.com/hindi/daily-updates", "https://archive.org/details/in.ernet.dli.2015.12345"
        )) assertTrue(url, analyzer.analyzeUrl(url).riskScore < 20)
    }

    @Test
    fun namesInOtherScriptsAreNotSpoofs() {
        for (url in listOf("https://xn--72c9abeds9a9cwam0ah8s6d7a.com", "https://xn--80aapampemcchfmo7a3c9ehj.xn--p1ai", "https://यूपी.भारत"))
            assertFalse(url, analyzer.analyzeUrl(url).hasPunycode)
    }

    @Test
    fun liveCheckFindsNewSitesAndOpensShortLinks() {
        val live = LiveLinkChecker(
            analyzer,
            lookUp = { if (it == "brand-new-scam.com") SafeDns.Verdict.Harmful(listOf("Quad9")) else SafeDns.Verdict.NotListed },
            expand = { if (it == "https://bit.ly/a") "https://t.co/b" else "https://brand-new-scam.com/login" }
        )
        assertEquals(ThreatLevel.CRITICAL, live.check("brand-new-scam.com/x").threatLevel)
        assertEquals(ThreatLevel.CRITICAL, live.check("bit.ly/a").threatLevel)
        assertEquals(ThreatLevel.UNKNOWN, live.check("https://some-small-shop.com").threatLevel)
        assertEquals(ThreatLevel.SAFE, live.check("https://sbi.bank.in").threatLevel)
        val offline = LiveLinkChecker(analyzer, lookUp = { SafeDns.Verdict.Offline })
        assertTrue(offline.check("https://some-small-shop.com").finalVerdict.contains("No internet"))
    }
}
