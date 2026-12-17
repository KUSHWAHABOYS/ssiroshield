package org.nexus.shield

import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.core.util.SecurityUtils
import org.nexus.shield.data.threat.DomainHashes
import org.nexus.shield.domain.engine.firewall.SafeDns
import org.nexus.shield.domain.engine.url.LiveLinkChecker
import org.nexus.shield.domain.engine.url.UrlSecurityAnalyzer
import java.io.File
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.Executors

/** Measures the link scanner on phishing links reported in the last hours, and on popular sites. Needs LIVE_TEST=1. */
class LiveMeasurementTest {
    @Test
    fun measure() {
        assumeTrue(System.getenv("LIVE_TEST") == "1")
        val list = DomainHashes.fromBytes(File("src/main/assets/threat_domains.bin").readBytes())
        val live = LiveLinkChecker(UrlSecurityAnalyzer(isKnownThreat = { h ->
            !UrlSecurityAnalyzer.isNeverBlocked(h) && SecurityUtils.domainAndParents(h).any { it !in UrlSecurityAnalyzer.SHARED_HOSTS && it in list }
        }))
        val pool = Executors.newFixedThreadPool(12)
        fun run(name: String, links: List<String>): Pair<Int, Int> {
            val results = links.map { link ->
                pool.submit(Callable {
                    val host = SecurityUtils.extractHostname(link)
                    Triple(link, live.check(link), SafeDns.check(host))
                })
            }.map { it.get() }
            val online = results.filter { it.third !== SafeDns.Verdict.DoesNotExist && it.third !== SafeDns.Verdict.Offline }
            val alarm = online.filter { it.second.threatLevel.severityOrder >= 3 }
            val warn = online.count { it.second.threatLevel == ThreatLevel.WARNING }
            println("LIVE $name: total=${links.size} online=${online.size} danger=${alarm.size} caution=$warn offline=${results.count { it.third === SafeDns.Verdict.Offline }}")
            for (s in listOf("Quad9", "Cloudflare")) println("LIVE   $s: ${online.count { (it.third as? SafeDns.Verdict.Harmful)?.by?.contains(s) == true }}")
            if (name == "popular") println("LIVE   flagged: " + alarm.map { it.second.canonicalDomain + it.second.indicators.map { i -> i.id } })
            return alarm.size to online.size
        }
        val fresh = URL("https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt").readText().lines().filter { it.isNotBlank() }
        val (caught, online) = run("phishing", fresh)
        val (wrong, popular) = run("popular", File("src/test/resources/popular_sample.txt").readLines())
        assertTrue("Wrongly flagged $wrong of $popular", wrong * 100 <= popular)
        assertTrue("Caught $caught of $online", caught > 0)
    }
}
