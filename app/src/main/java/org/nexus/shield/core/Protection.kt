package org.nexus.shield.core

import android.content.Context
import org.nexus.shield.data.repository.ProtectionStats
import org.nexus.shield.data.repository.ThreatHistoryRepository
import org.nexus.shield.data.threat.MalwareDatabase
import org.nexus.shield.data.threat.ThreatIntelligenceRepository
import org.nexus.shield.domain.engine.ai.LiteRtEngine
import org.nexus.shield.domain.engine.ai.TextTokenizer
import org.nexus.shield.domain.engine.firewall.FirewallRepository
import org.nexus.shield.domain.engine.message.MessageSecurityAnalyzer
import org.nexus.shield.core.model.MessageAnalysisReport
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.domain.engine.url.LiveLinkChecker
import org.nexus.shield.domain.engine.url.UrlSecurityAnalyzer

/** One shared set of engines, so every screen and service uses the same data and the same AI model. */
object Protection {
    lateinit var threats: ThreatIntelligenceRepository
        private set
    lateinit var malware: MalwareDatabase
        private set
    lateinit var ai: LiteRtEngine
        private set
    lateinit var links: UrlSecurityAnalyzer
        private set
    lateinit var messages: MessageSecurityAnalyzer
        private set

    lateinit var liveLinks: LiveLinkChecker
        private set

    /** Checks a message on the phone; if that finds nothing, also asks about the links inside it. */
    fun checkMessage(text: String): MessageAnalysisReport {
        val report = messages.analyzeMessage(text)
        if (report.threatLevel.severityOrder >= ThreatLevel.HIGH.severityOrder) return report
        val bad = report.extractedUrls.take(3).map { liveLinks.check(it) }.firstOrNull { it.threatLevel == ThreatLevel.CRITICAL }
            ?: return report
        return report.copy(
            threatLevel = ThreatLevel.CRITICAL,
            riskScore = bad.riskScore,
            detectedScamTypes = report.detectedScamTypes + "Harmful link",
            indicators = bad.indicators + report.indicators,
            finalVerdict = "Do not open the link in this message. ${bad.canonicalDomain} is a harmful site."
        )
    }

    fun init(context: Context) {
        val app = context.applicationContext
        FirewallRepository.init(app)
        ThreatHistoryRepository.init(app)
        ProtectionStats.init(app)
        threats = ThreatIntelligenceRepository(app)
        malware = MalwareDatabase(app)
        ai = LiteRtEngine(app, TextTokenizer.loadFromAssets(app))
        links = UrlSecurityAnalyzer(isKnownThreat = { threats.isMalicious(it) })
        liveLinks = LiveLinkChecker(links)
        messages = MessageSecurityAnalyzer(links) { ai.scoreMessage(it) }
    }
}
