package org.nexus.shield.domain.engine.url

import org.nexus.shield.core.model.ThreatIndicator
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.core.model.UrlAnalysisReport
import org.nexus.shield.core.util.SecurityUtils
import org.nexus.shield.domain.engine.firewall.SafeDns
import java.net.HttpURLConnection
import java.net.URL

/** The on-phone link rules plus a live question to Quad9 and Cloudflare, which track new harmful sites. */
class LiveLinkChecker(
    private val local: UrlSecurityAnalyzer,
    private val lookUp: (String) -> SafeDns.Verdict = SafeDns::check,
    private val expand: (String) -> String? = ::nextStop
) {

    companion object {
        /** Asks a link shortener where a link leads, without opening the destination. */
        fun nextStop(link: String): String? {
            val connection = URL(link).openConnection() as HttpURLConnection
            return try {
                connection.instanceFollowRedirects = false
                connection.connectTimeout = 4000
                connection.readTimeout = 4000
                connection.getHeaderField("Location")?.let { URL(URL(link), it).toString() }
            } catch (e: Exception) {
                null
            } finally {
                connection.disconnect()
            }
        }
    }

    /** Call from a background thread. */
    fun check(rawUrl: String): UrlAnalysisReport {
        var link = rawUrl.trim().let { if ("://" in it) it else "https://$it" }
        var hops = 0
        while (hops < 4 && SecurityUtils.extractHostname(link).lowercase() in UrlSecurityAnalyzer.URL_SHORTENERS) {
            link = try { expand(link) } catch (e: Exception) { null } ?: break
            hops++
        }
        val report = local.analyzeUrl(link).let { if (hops > 0) it.copy(originalUrl = "$rawUrl → $link") else it }
        if (report.threatLevel == ThreatLevel.SAFE || report.isIpHost) return report

        val host = try { java.net.IDN.toASCII(report.canonicalDomain) } catch (e: Exception) { report.canonicalDomain }
        return when (val verdict = lookUp(host)) {
            is SafeDns.Verdict.Harmful -> report.copy(
                threatLevel = ThreatLevel.CRITICAL,
                riskScore = 100,
                finalVerdict = "Do not open this link. ${verdict.by.joinToString(" and ")} block it as a harmful site.",
                indicators = listOf(
                    ThreatIndicator(
                        "LIVE_BLOCKED", "Blocked as Harmful Right Now",
                        "Live security services list this site as phishing or malware.",
                        ThreatLevel.CRITICAL, verdict.by.joinToString(", ")
                    )
                ) + report.indicators
            )
            SafeDns.Verdict.DoesNotExist -> report.copy(
                finalVerdict = if (report.threatLevel == ThreatLevel.UNKNOWN) "This site does not exist. It may be a typing mistake, or a scam page that was already removed." else report.finalVerdict
            )
            SafeDns.Verdict.NotListed -> report.withNote("Live check done: not on the Quad9 or Cloudflare lists. New scam sites can be missing.")
            SafeDns.Verdict.Offline -> report.withNote("No internet, so only the on-phone check was done.")
        }
    }

    private fun UrlAnalysisReport.withNote(note: String) = copy(finalVerdict = "$finalVerdict $note")
}
