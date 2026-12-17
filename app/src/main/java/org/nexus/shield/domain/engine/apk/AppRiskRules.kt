package org.nexus.shield.domain.engine.apk

import org.nexus.shield.core.model.ThreatIndicator
import org.nexus.shield.core.model.ThreatLevel

/** What is known about an app. No Android classes, so the scoring can be unit tested. */
data class AppFacts(
    val isSystem: Boolean = false,
    val label: String = "",
    /** False for app stores and for phone-to-phone transfer tools. */
    val isSideloaded: Boolean,
    val installer: String? = null,
    val permissions: Set<String> = emptySet(),
    val declaresAccessibility: Boolean = false,
    val accessibilityOn: Boolean = false,
    val declaresDeviceAdmin: Boolean = false,
    val readsNotifications: Boolean = false,
    /** Null when unknown, as for an APK file that is not installed. */
    val hasIcon: Boolean? = null,
    val targetSdk: Int = 34,
    val isTestSigned: Boolean = false,
    /** Name of the known malware or spyware this app matches. */
    val knownMalware: String? = null,
    val knownSpyware: String? = null,
    val findings: ApkFindings = ApkFindings()
)

object AppRiskRules {

    /** Names that Indian fraud apps hide behind. The real ones come from the Play Store. */
    private val BAIT_NAME = Regex(
        """(?i)(^|[^a-z])(sbi|yono|hdfc|icici|axis|pnb|kotak|canara|union\s*bank|indus\s*ind|bank|rto|e?-?\s?challan|m?-?parivahan|pm[\s-]*kisan|aadh?aa?r|uidai|epfo|pan\s*card|kyc|electricity|bijli|discom|income\s*tax|phone\s*pe|paytm|google\s*pay|gpay|bhim|credit\s*card|reward\s*points?|customer\s*(care|support)|wedding|invitation|play\s*protect|google\s*play|yojana)($|[^a-z])|बैंक|चालान|योजना|केवाईसी|निमंत्रण|बिजली"""
    )

    fun score(app: AppFacts): Triple<ThreatLevel, Int, List<ThreatIndicator>> {
        if (app.isSystem) return Triple(ThreatLevel.SAFE, 0, emptyList())
        val found = mutableListOf<ThreatIndicator>()
        var score = 0
        fun add(id: String, title: String, text: String, level: ThreatLevel, points: Int, detail: String? = null) {
            found.add(ThreatIndicator(id, title, text, level, detail))
            score += points
        }
        fun has(name: String) = "android.permission.$name" in app.permissions
        val outside = app.isSideloaded
        val readsSms = has("READ_SMS") || has("RECEIVE_SMS")
        val inside = app.findings

        // 1. Certain: this exact app is known
        if (app.knownMalware != null) add(
            "KNOWN_MALWARE", "Known Malware",
            "Security researchers have identified this exact file as malware. Uninstall it now.",
            ThreatLevel.CRITICAL, 100, app.knownMalware
        )
        if (app.knownSpyware != null) add(
            "KNOWN_SPYWARE", "Known Spying App",
            "This app is used to watch a phone secretly. If you did not install it, someone may be watching you.",
            if (outside) ThreatLevel.CRITICAL else ThreatLevel.HIGH, if (outside) 90 else 60, app.knownSpyware
        )

        // 2. What its code does
        if (inside.sendsToTelegramBot) add(
            "TELEGRAM_EXFILTRATION", "Sends Data to a Telegram Bot",
            "Fraud apps use this to pass your SMS and OTPs to criminals.",
            if (readsSms) ThreatLevel.CRITICAL else ThreatLevel.HIGH, if (readsSms) 60 else 35
        )
        if (inside.forwardsCalls && has("CALL_PHONE")) add(
            "CALL_FORWARDING", "Can Forward Your Calls",
            "It contains codes that send your calls, including OTP calls, to another number.", ThreatLevel.HIGH, 40
        )
        if (inside.hiddenApp != null) add(
            "HIDDEN_PAYLOAD", "Another App Hidden Inside",
            "It carries a second program that it can install or run later.",
            ThreatLevel.HIGH, if (has("REQUEST_INSTALL_PACKAGES")) 45 else 25, inside.hiddenApp
        )
        if (inside.isTampered) add(
            "TAMPERED_FILE", "File Made Hard to Check",
            "The app file is damaged on purpose, a trick malware uses to avoid scanners.", ThreatLevel.HIGH, 40
        )

        // 3. Pretending to be a bank or government app
        if (outside && BAIT_NAME.containsMatchIn(app.label)) add(
            "FAKE_OFFICIAL_APP", "Pretends to Be an Official App",
            "Banks, RTO and government offices give their apps only on the Play Store, never as a file.",
            ThreatLevel.HIGH, 45, "App name: ${app.label}"
        )

        // 4. What it is allowed to do. Store apps such as WhatsApp need many of these, so they count for less there
        if (outside) add(
            "SIDELOADED_UNVERIFIED_SOURCE", "Not Installed From an App Store",
            "This app came from a browser, a message or a file. If you did not install it yourself, remove it.",
            ThreatLevel.WARNING, 20, "Installer: ${app.installer ?: "unknown"}"
        )
        if (readsSms && has("INTERNET")) add(
            "SMS_TROJAN_CAPABILITY", "Can Read SMS and Use the Internet",
            "It could read your bank OTPs and send them to someone else.",
            if (outside) ThreatLevel.HIGH else ThreatLevel.INFORMATIONAL, if (outside) 40 else 5
        )
        if (app.accessibilityOn) add(
            "ACCESSIBILITY_SERVICE_ACTIVE", "Accessibility Control Is ON",
            "It can read your screen and tap for you. Turn this off unless you trust the app fully.",
            if (outside) ThreatLevel.CRITICAL else ThreatLevel.WARNING, if (outside) 50 else 20
        ) else if (app.declaresAccessibility) add(
            "ACCESSIBILITY_SERVICE_CAPABILITY", "Can Ask for Accessibility Control",
            "Do not turn it on if the app asks.",
            if (outside) ThreatLevel.HIGH else ThreatLevel.INFORMATIONAL, if (outside) 30 else 5
        )
        if (app.declaresDeviceAdmin) add(
            "DEVICE_ADMIN_PRIVILEGE", "Can Ask to Be Device Administrator",
            "An administrator can lock the phone or make the app hard to remove.",
            if (outside) ThreatLevel.HIGH else ThreatLevel.INFORMATIONAL, if (outside) 25 else 5
        )
        if (outside) {
            if (app.hasIcon == false) add(
                "NO_ICON", "Hides Itself", "This app shows no icon, so you would not notice it.", ThreatLevel.WARNING, 25
            )
            if (app.readsNotifications) add(
                "READS_NOTIFICATIONS", "Can Ask to Read Notifications",
                "OTPs and private messages appear in notifications.", ThreatLevel.WARNING, 15
            )
            if (has("SYSTEM_ALERT_WINDOW")) add(
                "SCREEN_OVERLAY_TAPJACKING", "Can Draw Over Other Apps",
                "It could show a fake screen on top of your bank app.", ThreatLevel.WARNING, 10
            )
            if (has("REQUEST_INSTALL_PACKAGES")) add(
                "PACKAGE_INSTALLER_DROPPER", "Can Install Other Apps",
                "It may ask to install more APK files.", ThreatLevel.WARNING, 10
            )
            if (app.isTestSigned) add(
                "TEST_SIGNED", "No Real Developer Signature",
                "It is signed with a public test key, so nobody can tell who made it.", ThreatLevel.WARNING, 10
            )
            if (app.targetSdk < 26) add(
                "OLD_TARGET", "Built for a Very Old Android",
                "Malware does this to avoid newer safety checks.", ThreatLevel.WARNING, 10
            )
        }

        score = score.coerceIn(0, 100)
        val level = when {
            found.any { it.level == ThreatLevel.CRITICAL } || score >= 85 -> ThreatLevel.CRITICAL
            score >= 50 -> ThreatLevel.HIGH
            score >= 20 -> ThreatLevel.WARNING
            else -> ThreatLevel.SAFE
        }
        return Triple(level, score, found)
    }
}
