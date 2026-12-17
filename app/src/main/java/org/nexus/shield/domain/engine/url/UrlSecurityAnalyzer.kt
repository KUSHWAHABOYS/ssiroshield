package org.nexus.shield.domain.engine.url

import org.nexus.shield.core.model.ThreatIndicator
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.core.model.UrlAnalysisReport
import org.nexus.shield.core.util.SecurityUtils
import java.net.IDN
import java.net.URI
import java.util.Locale

class UrlSecurityAnalyzer(
    private val localThreatBlocklist: Set<String> = emptySet(),
    private val isKnownThreat: (String) -> Boolean = { false },
    private val trustedDomains: Set<String> = DEFAULT_TRUSTED_DOMAINS
) {

    companion object {
        val SUSPICIOUS_TLDS = setOf(
            "xyz", "top", "click", "buzz", "fit", "rest", "tk", "ml", "ga",
            "cf", "gq", "su", "monster", "work", "icu", "cam", "sbs", "cfd",
            "download", "racing", "date", "faith", "cricket", "party", "online"
        )

        val URL_SHORTENERS = setOf(
            "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy",
            "goo.gl", "ow.ly", "buff.ly", "adf.ly", "rebrand.ly", "rotf.lol"
        )

        val TARGETED_BRANDS_INDIA = listOf(
            "sbi", "yono", "hdfc", "icici", "pnb", "axis", "kotak", "bob",
            "canara", "unionbank", "paytm", "phonepe", "gpay", "bhim", "aadhaar",
            "uidai", "incometax", "parivahan", "challan", "epfo", "irctc",
            "electricity", "bijli", "bescom", "msedcl", "discom"
        )

        val SUSPICIOUS_KEYWORDS = listOf(
            "kyc", "verify", "update", "pan-link", "login-security", "blocked-account",
            "suspended", "unblock", "refund", "cashback", "lottery", "claim-reward",
            "free-recharge", "apk-download", "fastag-recharge", "otp", "credential"
        )

        /** Anyone can publish a page on these, so the host name says nothing about safety. */
        val SHARED_HOSTS = setOf(
            "docs.google.com", "sites.google.com", "forms.gle", "drive.google.com", "script.google.com",
            "storage.googleapis.com", "firebasestorage.googleapis.com", "dweb.link", "ipfs.io",
            "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "r2.dev", "vercel.app", "netlify.app",
            "github.io", "weebly.com", "wixsite.com", "blogspot.com", "wordpress.com", "glitch.me",
            "notion.site", "gitbook.io", "surge.sh", "square.site", "craftum.io", "webflow.io", "framer.app",
            "carrd.co", "onrender.com", "herokuapp.com", "replit.app", "azurewebsites.net", "web.core.windows.net",
            "myshopify.com", "godaddysites.com", "mystrikingly.com", "wixstudio.com", "lovable.app", "000webhostapp.com", "linktr.ee", "amazonaws.com", "cloudfront.net"
        )

        val DEFAULT_TRUSTED_DOMAINS = setOf(
            // Registration under these is restricted to banks and government bodies in India
            "bank.in", "gov.in", "nic.in",
            "npci.org.in", "bhimupi.org.in", "rbi.org.in", "pnb.co.in", "unionbankofindia.co.in", "fastag.org",
            "airtel.in", "jio.com", "myntra.com", "facebook.com", "instagram.com", "wikipedia.org",
            "github.com", "x.com", "telegram.org", "icicidirect.com", "icicilombard.com", "iciciprulife.com",
            "icicisecurities.com", "hdfclife.com", "hdfcergo.com", "hdfcsec.com", "hdfcfund.com", "sbicard.com",
            "sbilife.co.in", "sbimf.com", "axismf.com", "axisdirect.in", "kotaksecurities.com", "kotakneo.com", "mahadiscom.in", "irctctourism.com", "adanielectricity.com", "paytmmoney.com", "paytm.me", "irctc.com",
            "google.com", "google.co.in", "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com",
            "icicibank.com", "axisbank.com", "kotak.com", "bankofbaroda.in", "pnbindia.in",
            "canarabank.com", "paytm.com", "phonepe.com", "uidai.gov.in", "incometax.gov.in",
            "parivahan.gov.in", "epfindia.gov.in", "irctc.co.in", "whatsapp.com", "apple.com",
            "microsoft.com", "youtube.com", "amazon.in", "flipkart.com", "cybercrime.gov.in"
        )

        private val IP_PATTERN = Regex("""^(\d{1,3}\.){3}\d{1,3}(:\d+)?$""")

        /** Famous names that scammers copy worldwide. They count only beside another sign, such as free hosting. */
        private val WORLD_BRANDS = listOf(
            "facebook", "instagram", "whatsapp", "netflix", "microsoft", "office365", "outlook", "paypal", "coinbase",
            "metamask", "binance", "telegram", "roblox", "steam", "apple", "icloud", "amazon", "gmail", "dhl", "fedex", "usps", "ledger"
        )
        private val LOGIN_WORDS = Regex("login|signin|sign-in|verify|secure|support|wallet|account|recover|unlock|billing|helpdesk")

        /** These words are short enough to appear inside unrelated names ("bobsled", "taxis"). */
        private val SHORT_BRANDS = setOf("sbi", "pnb", "bob", "axis", "bhim", "gpay", "yono", "kotak")

        fun isSharedHost(host: String) = SecurityUtils.matchesDomain(host, SHARED_HOSTS)

        fun isTrusted(host: String, trusted: Set<String> = DEFAULT_TRUSTED_DOMAINS) =
            !isSharedHost(host) && SecurityUtils.matchesDomain(host, trusted)

        fun isNeverBlocked(host: String) = host in SHARED_HOSTS || isTrusted(host)

        private fun mentions(text: String, word: String): Boolean =
            if (word in SHORT_BRANDS || word == "otp" || word == "update")
                Regex("(^|[^a-z])(online|net|my|e|www)?$word($|[^a-z]|bank|card|net|online|kyc|yono|login|pay|reward)").containsMatchIn(text)
            else text.contains(word)
    }

    fun analyzeUrl(rawUrl: String): UrlAnalysisReport {
        val trimmed = rawUrl.trim()
        val normalizedUrl = if (!trimmed.contains("://")) "https://$trimmed" else trimmed

        val indicators = mutableListOf<ThreatIndicator>()
        var riskScore = 0

        // Parse host safely without failing on international / homoglyph characters
        val hostFromClean = SecurityUtils.extractHostname(normalizedUrl)
        val (hasHomoglyph, homoglyphDecoded) = SecurityUtils.hasHomoglyphSpoofing(hostFromClean)

        val asciiHost = try {
            IDN.toASCII(hostFromClean)
        } catch (e: Exception) {
            hostFromClean
        }

        val hasPunycodePrefix = asciiHost.lowercase(Locale.ROOT).contains("xn--")
        val decodedIdn = try {
            if (hasPunycodePrefix) IDN.toUnicode(asciiHost) else null
        } catch (e: Exception) {
            null
        }

        val hostLower = hostFromClean.lowercase(Locale.ROOT)
        val asciiHostLower = asciiHost.lowercase(Locale.ROOT)

        // 1. Check verified threat intelligence blocklist
        if (localThreatBlocklist.contains(hostLower) ||
            localThreatBlocklist.contains(asciiHostLower) ||
            isKnownThreat(asciiHostLower)
        ) {
            indicators.add(
                ThreatIndicator(
                    id = "THREAT_INTEL_MATCH",
                    title = "Known Phishing Domain",
                    description = "This domain is on the public Phishing.Database list of active phishing sites.",
                    level = ThreatLevel.CRITICAL,
                    technicalDetail = "Matched blocklist entry: $hostLower"
                )
            )
            riskScore += 95
        }

        // 2. Direct IP Address Host Detection
        val isIpHost = IP_PATTERN.matches(hostFromClean)
        if (isIpHost) {
            indicators.add(
                ThreatIndicator(
                    id = "IP_HOST_ADDRESS",
                    title = "Raw IP Address Host",
                    description = "Legitimate banking and enterprise portals use registered domain names. Bare IP hosts are commonly used in short-lived credential phishing servers.",
                    level = ThreatLevel.HIGH,
                    technicalDetail = "Host is IPv4: $hostFromClean"
                )
            )
            riskScore += 40
        }

        // 3. Punycode & Homoglyph Spoofing Detection
        // A name written fully in Hindi, Thai or another script is normal, not a spoof
        val isLookalike = SecurityUtils.looksLikeLatin(decodedIdn ?: hostLower)
        if (isLookalike) {
            val detail = if (hasPunycodePrefix) "Punycode decoded: $decodedIdn" else "Homoglyph detected: $homoglyphDecoded"
            indicators.add(
                ThreatIndicator(
                    id = "HOMOGLYPH_PUNYCODE_SPOOF",
                    title = "Lookalike Homoglyph Spoofing",
                    description = "This domain uses international characters to mimic legitimate brand names (e.g. Cyrillic characters replacing Latin letters).",
                    level = ThreatLevel.CRITICAL,
                    technicalDetail = detail
                )
            )
            riskScore += 50
        }

        // 4. URL Shortener Detection
        val isShortener = URL_SHORTENERS.contains(hostLower) || URL_SHORTENERS.contains(asciiHostLower)
        if (isShortener) {
            indicators.add(
                ThreatIndicator(
                    id = "URL_SHORTENER_MASK",
                    title = "Shortened URL Masking",
                    description = "This link uses a URL shortening service that conceals the true final destination. Scammers frequently use short links to bypass automated filters.",
                    level = ThreatLevel.WARNING,
                    technicalDetail = "Shortener service: $hostLower"
                )
            )
            riskScore += 20
        }

        // 5. Brand Impersonation in Host, Subdomain, or Path
        val fullUrlLower = normalizedUrl.lowercase(Locale.ROOT)
        val isCheapTld = asciiHostLower.substringAfterLast('.') in SUSPICIOUS_TLDS
        val worldBrands = WORLD_BRANDS.filter { hostLower.contains(it) }.takeIf {
            isSharedHost(hostLower) || isCheapTld || ('-' in hostLower && LOGIN_WORDS.containsMatchIn(hostLower))
        }.orEmpty()
        val brandsInHost = worldBrands + TARGETED_BRANDS_INDIA.filter { mentions(hostLower, it) }
        val pathLower = fullUrlLower.substringAfter("://").let { if ('/' in it) it.substringAfter('/') else "" }
        val matchedBrands = brandsInHost.ifEmpty { TARGETED_BRANDS_INDIA.filter { mentions(pathLower, it) } }

        val isShared = isSharedHost(hostLower)
        val isTrustedExactOrSubdomain = isTrusted(asciiHostLower, trustedDomains)
        val isBarePathMention = brandsInHost.isEmpty() && !isIpHost && !isShortener && !isShared

        if (isShared) {
            indicators.add(
                ThreatIndicator(
                    id = "SHARED_HOSTING",
                    title = "Page Anyone Can Create",
                    description = "This is a free page or form service. Banks and government offices never collect KYC, card or PIN details here.",
                    level = ThreatLevel.WARNING,
                    technicalDetail = "Host: $hostLower"
                )
            )
            riskScore += 20
        }

        // "https://sbi.co.in@evil.com" opens evil.com
        val authority = normalizedUrl.substringAfter("://").replace('\\', '/').substringBefore('/').substringBefore('?').substringBefore('#')
        if ('@' in authority) {
            indicators.add(
                ThreatIndicator(
                    id = "HIDDEN_REAL_HOST",
                    title = "Real Address Is Hidden",
                    description = "The part before the @ sign is a decoy. This link really opens $hostLower.",
                    level = ThreatLevel.CRITICAL,
                    technicalDetail = "Real host: $hostLower"
                )
            )
            riskScore += 60
        }

        // A news article may have "sbi" in its path, so a name in the path alone counts for little
        if (matchedBrands.isNotEmpty() && !isTrustedExactOrSubdomain && !isBarePathMention) {
            val brandInHost = matchedBrands.joinToString(", ")
            indicators.add(
                ThreatIndicator(
                    id = "BRAND_IMPERSONATION",
                    title = "Suspected Brand Impersonation",
                    description = "The link refers to recognized financial/government brands ($brandInHost) but is NOT hosted on their official verified domain.",
                    level = ThreatLevel.CRITICAL,
                    technicalDetail = "Host: $hostLower | Matched Brand: $brandInHost"
                )
            )
            riskScore += if (brandsInHost.isEmpty()) 25 else 45
        }

        // 6. Suspicious TLD
        val domainParts = asciiHostLower.split(".")
        val subdomainCount = domainParts.size
        val tldCandidate = if (domainParts.size >= 2) domainParts.last() else null

        val isSuspiciousTld = tldCandidate != null && SUSPICIOUS_TLDS.contains(tldCandidate)
        if (isSuspiciousTld) {
            indicators.add(
                ThreatIndicator(
                    id = "SUSPICIOUS_TLD",
                    title = "High-Risk Domain Extension (.$tldCandidate)",
                    description = "The .$tldCandidate domain extension has a statistically high correlation with malware campaigns, disposable scam sites, and phishing kits.",
                    level = ThreatLevel.HIGH,
                    technicalDetail = "TLD: .$tldCandidate"
                )
            )
            riskScore += 30
        }

        // 8. Phishing Keywords in URL Path & Query
        val matchedKeywords = SUSPICIOUS_KEYWORDS.filter { mentions(fullUrlLower, it) }
        if (matchedKeywords.isNotEmpty() && !isTrustedExactOrSubdomain) {
            indicators.add(
                ThreatIndicator(
                    id = "PHISHING_KEYWORDS_FOUND",
                    title = "Phishing Trigger Keywords Detected",
                    description = "URL path contains sensitive action keywords (${matchedKeywords.joinToString(", ")}) often used in credential harvesting campaigns.",
                    level = ThreatLevel.HIGH,
                    technicalDetail = "Keywords: ${matchedKeywords.joinToString(", ")}"
                )
            )
            // Words in the host itself are far more telling than words in a page address
            riskScore += if (matchedKeywords.any { mentions(hostLower, it) } || indicators.size > 1) 25 else 10
        }

        // 9. Excessive Subdomain Stacking
        if (subdomainCount > 5 && !isTrustedExactOrSubdomain) {
            indicators.add(
                ThreatIndicator(
                    id = "DEEP_SUBDOMAIN_NESTING",
                    title = "Excessive Subdomain Nesting",
                    description = "Host has $subdomainCount subdomain levels. Fraudsters use deep nesting to trick users whose mobile address bars truncate the trailing real domain.",
                    level = ThreatLevel.WARNING,
                    technicalDetail = "Subdomain count: $subdomainCount"
                )
            )
            riskScore += 15
        }

        // If trusted domain and no homoglyphs or anomalies found
        if (isTrustedExactOrSubdomain && !isLookalike && '@' !in authority) {
            riskScore = 0
            indicators.clear()
            indicators.add(
                ThreatIndicator(
                    id = "TRUSTED_DOMAIN_MATCH",
                    title = "Known Legitimate Domain",
                    description = "This is the official address of a known bank, government office or major service.",
                    level = ThreatLevel.SAFE,
                    technicalDetail = "Domain: $hostLower"
                )
            )
        }

        val clampedScore = riskScore.coerceIn(0, 100)
        val finalThreatLevel = when {
            clampedScore >= 70 -> ThreatLevel.CRITICAL
            clampedScore >= 40 -> ThreatLevel.HIGH
            clampedScore >= 20 -> ThreatLevel.WARNING
            isTrustedExactOrSubdomain -> ThreatLevel.SAFE
            else -> ThreatLevel.UNKNOWN
        }

        val verdict = when (finalThreatLevel) {
            ThreatLevel.CRITICAL -> "Do not open this link. It looks like a fake site made to steal money or passwords."
            ThreatLevel.HIGH -> "This link is probably fake. Do not enter any password, PIN or card details."
            ThreatLevel.WARNING -> "Be careful. This link hides where it goes or uses an address type that scammers like."
            ThreatLevel.SAFE -> "This is a known official address."
            ThreatLevel.UNKNOWN -> "No warning signs found, but this site is not on the official list. Stay careful with passwords and payments."
            else -> "UNKNOWN"
        }

        return UrlAnalysisReport(
            originalUrl = rawUrl,
            canonicalDomain = hostLower,
            isIpHost = isIpHost,
            hasPunycode = isLookalike,
            decodedPunycode = decodedIdn ?: homoglyphDecoded,
            subdomainCount = subdomainCount,
            suspiciousTld = if (isSuspiciousTld) tldCandidate else null,
            matchedPhishingKeywords = matchedKeywords,
            threatLevel = finalThreatLevel,
            riskScore = clampedScore,
            indicators = indicators,
            finalVerdict = verdict
        )
    }
}
