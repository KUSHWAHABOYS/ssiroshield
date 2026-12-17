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

    fun init(context: Context) {
        val app = context.applicationContext
        FirewallRepository.init(app)
        ThreatHistoryRepository.init(app)
        ProtectionStats.init(app)
        threats = ThreatIntelligenceRepository(app)
        malware = MalwareDatabase(app)
        ai = LiteRtEngine(app, TextTokenizer.loadFromAssets(app))
        links = UrlSecurityAnalyzer(isKnownThreat = { threats.isMalicious(it) })
        messages = MessageSecurityAnalyzer(links) { ai.scoreMessage(it) }
    }
}
