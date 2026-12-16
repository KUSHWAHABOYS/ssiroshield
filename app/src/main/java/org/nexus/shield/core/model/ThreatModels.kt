package org.nexus.shield.core.model

enum class ThreatLevel(val label: String, val severityOrder: Int) {
    SAFE("LOW RISK", 0),
    INFORMATIONAL("INFORMATIONAL", 1),
    WARNING("SUSPICIOUS", 2),
    HIGH("HIGH RISK", 3),
    CRITICAL("DANGER", 4),
    UNKNOWN("UNVERIFIED", 1)
}

enum class ThreatCategory(val displayName: String) {
    PHISHING_URL("Phishing Link"),
    SCAM_MESSAGE("Scam Message"),
    MALICIOUS_APK("Malicious App / APK"),
    RISKY_PERMISSION("Privacy / Permission Risk"),
    BLOCKED_DOMAIN("Firewall Blocked Domain"),
    UPI_FRAUD("UPI / Payment Fraud"),
    SYSTEM_RISK("System Security Risk")
}

data class ThreatIndicator(
    val id: String,
    val title: String,
    val description: String,
    val level: ThreatLevel,
    val technicalDetail: String? = null
)

data class ScanResult(
    val id: String,
    val category: ThreatCategory,
    val threatLevel: ThreatLevel,
    val title: String,
    val summary: String,
    val riskScore: Int, // 0 - 100
    val indicators: List<ThreatIndicator>,
    val recommendation: String,
    val timestamp: Long = System.currentTimeMillis(),
    val rawTarget: String
)

data class UrlAnalysisReport(
    val originalUrl: String,
    val canonicalDomain: String,
    val isIpHost: Boolean,
    val hasPunycode: Boolean,
    val decodedPunycode: String?,
    val entropyScore: Double,
    val subdomainCount: Int,
    val suspiciousTld: String?,
    val matchedPhishingKeywords: List<String>,
    val threatLevel: ThreatLevel,
    val riskScore: Int,
    val indicators: List<ThreatIndicator>,
    val finalVerdict: String
)

data class MessageAnalysisReport(
    val rawText: String,
    val detectedLanguage: String,
    val detectedScamTypes: List<String>,
    val urgencyScore: Int,
    val hasMonetaryIncentive: Boolean,
    val extractedUrls: List<String>,
    val extractedPhoneNumbers: List<String>,
    val extractedUpiIds: List<String>,
    val threatLevel: ThreatLevel,
    val riskScore: Int,
    val indicators: List<ThreatIndicator>,
    val finalVerdict: String,
    val aiScore: Float?
)

data class ApkSecurityReport(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val versionCode: Long,
    val isSystemApp: Boolean,
    val installerSource: String?,
    val isSideloaded: Boolean,
    val sha256Fingerprint: String,
    val requestedPermissions: List<String>,
    val dangerousPermissions: List<String>,
    val hasAccessibilityService: Boolean,
    val hasDeviceAdmin: Boolean,
    val hasSmsAndInternetCombination: Boolean,
    val threatLevel: ThreatLevel,
    val riskScore: Int,
    val indicators: List<ThreatIndicator>
)

data class FirewallLogEntry(
    val id: Long,
    val timestamp: Long = System.currentTimeMillis(),
    val queriedDomain: String,
    val isBlocked: Boolean,
    val reason: String,
    val category: ThreatCategory = ThreatCategory.BLOCKED_DOMAIN,
    val clientIp: String = "127.0.0.1"
)

data class PrivacyAuditItem(
    val permissionName: String,
    val friendlyName: String,
    val iconName: String,
    val riskTier: ThreatLevel,
    val description: String,
    val grantedAppsCount: Int,
    val apps: List<String>
)
