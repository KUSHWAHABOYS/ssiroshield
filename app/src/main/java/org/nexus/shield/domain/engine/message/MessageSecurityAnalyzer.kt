package org.nexus.shield.domain.engine.message

import org.nexus.shield.core.model.MessageAnalysisReport
import org.nexus.shield.core.model.ThreatIndicator
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.core.util.SecurityUtils
import org.nexus.shield.domain.engine.url.UrlSecurityAnalyzer

class MessageSecurityAnalyzer(
    private val urlAnalyzer: UrlSecurityAnalyzer = UrlSecurityAnalyzer(),
    /** Scam probability from the on-device model, or null when it cannot run. */
    private val aiScore: (String) -> Float? = { null }
) {

    fun analyzeMessage(text: String): MessageAnalysisReport {
        val trimmed = text.trim()
        val indicators = mutableListOf<ThreatIndicator>()
        val detectedScamTypes = mutableListOf<String>()
        var totalRiskScore = 0

        // Extract entities
        val urls = SecurityUtils.extractUrls(trimmed)
        val phones = SecurityUtils.extractPhoneNumbers(trimmed)
        val upis = SecurityUtils.extractUpiVpas(trimmed)

        // Detect language
        val detectedLang = when {
            trimmed.any { it in '\u0900'..'\u097F' } -> "Hindi (Devanagari)"
            trimmed.contains(Regex("""(?i)\b(karein|hoga|hai|aapka|turant|paise|kare|raat|bijli)\b""")) -> "Hinglish (Hindi in Latin script)"
            else -> "English"
        }

        fun List<Regex>.hit() = any { it.containsMatchIn(trimmed) }

        val urlReports = urls.map { it to urlAnalyzer.analyzeUrl(it) }
        val hasUnverifiedUrl = urlReports.any { it.second.threatLevel != ThreatLevel.SAFE }
        val urgencyCount = URGENCY.sumOf { it.findAll(trimmed).count() }
        val urgencyScore = (urgencyCount * 25).coerceAtMost(100)
        val hasMonetaryIncentive = MONEY.hit()
        val asksToAct = CALL_TO_ACTION.hit()
        val isSafetyAdvice = SAFETY_ADVICE.hit() && !hasUnverifiedUrl && phones.isEmpty()

        // How hard the message pushes the reader to act
        val pressure = listOf(urgencyCount > 0, asksToAct, hasUnverifiedUrl, phones.isNotEmpty()).count { it }

        // 1. Scam patterns
        var hasTopicMatch = false
        for (rule in SCAM_RULES) {
            val topic = rule.weak.hit()
            val matched = !isSafetyAdvice && (rule.strong.hit() || (topic && pressure >= 2))
            hasTopicMatch = hasTopicMatch || topic
            if (matched) {
                detectedScamTypes.add(rule.scamType)
                totalRiskScore += rule.baseScore
                indicators.add(ThreatIndicator(rule.id, rule.title, rule.explanation, rule.severity))
            }
        }

        // 2. On-device AI. It never raises an alarm alone: the message must also push the reader to act.
        val ai = aiScore(trimmed)
        if (ai != null && ai >= 0.85f && !isSafetyAdvice) {
            val alone = detectedScamTypes.isEmpty()
            // "Recharge at jio.com" is an advertisement, not a scam
            val onlyOfficialLinks = urlReports.isNotEmpty() && !hasUnverifiedUrl
            if (!alone || !onlyOfficialLinks && ( pressure >= 2 || (asksToAct && hasMonetaryIncentive) || (ai >= 0.97f && hasUnverifiedUrl))) {
                indicators.add(
                    ThreatIndicator(
                        id = "AI_PATTERN_MATCH",
                        title = "AI: Reads Like a Scam",
                        description = "The on-device model finds this wording similar to known fraud messages.",
                        level = ThreatLevel.WARNING,
                        technicalDetail = "Model score: ${"%.0f".format(ai * 100)}%"
                    )
                )
                totalRiskScore += if (alone) 40 else 10
            }
        }

        // 3. Urgency and money matter only beside another sign
        if (urgencyCount > 0 && (detectedScamTypes.isNotEmpty() || hasUnverifiedUrl || hasTopicMatch)) {
            indicators.add(
                ThreatIndicator(
                    id = "ARTIFICIAL_URGENCY",
                    title = "Pressure to Act Fast",
                    description = "The message hurries you so that you act before checking.",
                    level = if (urgencyScore >= 50) ThreatLevel.HIGH else ThreatLevel.WARNING
                )
            )
            totalRiskScore += (urgencyScore * 0.25).toInt()
        }
        if (hasMonetaryIncentive && detectedScamTypes.isNotEmpty()) {
            indicators.add(
                ThreatIndicator(
                    id = "FINANCIAL_PROMISE_LEVERAGE",
                    title = "Money Used as Bait",
                    description = "Mentions money, a prize or cashback to win your cooperation.",
                    level = ThreatLevel.HIGH
                )
            )
            totalRiskScore += 15
        }

        // 4. Links inside the message
        for ((url, report) in urlReports) {
            if (report.threatLevel == ThreatLevel.CRITICAL || report.threatLevel == ThreatLevel.HIGH) {
                indicators.add(
                    ThreatIndicator(
                        id = "MALICIOUS_LINK_INSIDE_MESSAGE",
                        title = "Dangerous Link in Message",
                        description = "The message sends you to ${report.canonicalDomain}. Do not open it.",
                        level = report.threatLevel,
                        technicalDetail = "Link: $url | Risk: ${report.riskScore}"
                    )
                )
                totalRiskScore += if (report.threatLevel == ThreatLevel.CRITICAL) 70 else 40
            } else if (report.threatLevel == ThreatLevel.WARNING) {
                indicators.add(
                    ThreatIndicator(
                        id = "UNVERIFIED_LINK_INSIDE_MESSAGE",
                        title = "Unverified Link in Message",
                        description = "Could not confirm who runs ${report.canonicalDomain}.",
                        level = ThreatLevel.WARNING,
                        technicalDetail = "Link: $url"
                    )
                )
                totalRiskScore += 20
            }
        }

        // 5. Personal phone number in a bank or utility scam
        if (phones.isNotEmpty() && ("Utility Bill Scam" in detectedScamTypes || "Banking & KYC Fraud" in detectedScamTypes)) {
            indicators.add(
                ThreatIndicator(
                    id = "FRAUDULENT_CALL_ACTION",
                    title = "Private Number Instead of Official Helpline",
                    description = "Do not call ${phones.joinToString(", ")}. Use the number on your card, bill or the official website.",
                    level = ThreatLevel.HIGH
                )
            )
            totalRiskScore += 20
        }

        val hasCriticalRule = indicators.any { it.level == ThreatLevel.CRITICAL }
        val clampedScore = totalRiskScore.coerceIn(if (hasCriticalRule) 70 else 0, 100)

        val finalLevel = when {
            hasCriticalRule || clampedScore >= 70 -> ThreatLevel.CRITICAL
            clampedScore >= 40 -> ThreatLevel.HIGH
            clampedScore >= 20 -> ThreatLevel.WARNING
            else -> ThreatLevel.SAFE
        }

        val verdict = when (finalLevel) {
            ThreatLevel.CRITICAL -> "This looks like a scam. Do not open the link, call the number or share any OTP or PIN."
            ThreatLevel.HIGH -> "This is probably a scam. Check with the real company or person first."
            ThreatLevel.WARNING -> "Be careful. Check who sent this before you do anything."
            ThreatLevel.SAFE -> "No scam signs found."
            else -> "UNKNOWN"
        }

        return MessageAnalysisReport(
            rawText = trimmed,
            detectedLanguage = detectedLang,
            detectedScamTypes = detectedScamTypes,
            urgencyScore = urgencyScore,
            hasMonetaryIncentive = hasMonetaryIncentive,
            extractedUrls = urls,
            extractedPhoneNumbers = phones,
            extractedUpiIds = upis,
            threatLevel = finalLevel,
            riskScore = clampedScore,
            indicators = indicators,
            finalVerdict = verdict,
            aiScore = ai
        )
    }
}
