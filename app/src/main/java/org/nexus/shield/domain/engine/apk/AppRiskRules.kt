package org.nexus.shield.domain.engine.apk

import org.nexus.shield.core.model.ThreatIndicator
import org.nexus.shield.core.model.ThreatLevel

/** What is known about an app. No Android classes, so the scoring can be unit tested. */
data class AppFacts(
    val isSystem: Boolean,
    val isSideloaded: Boolean,
    val installer: String?,
    val permissions: Set<String>,
    val declaresAccessibility: Boolean,
    val accessibilityOn: Boolean,
    val declaresDeviceAdmin: Boolean
)

object AppRiskRules {

    fun score(app: AppFacts): Triple<ThreatLevel, Int, List<ThreatIndicator>> {
        if (app.isSystem) return Triple(ThreatLevel.SAFE, 0, emptyList())
        val found = mutableListOf<ThreatIndicator>()
        var score = 0
        fun add(id: String, title: String, text: String, level: ThreatLevel, points: Int, detail: String? = null) {
            found.add(ThreatIndicator(id, title, text, level, detail))
            score += points
        }
        fun has(name: String) = "android.permission.$name" in app.permissions

        // Store apps such as WhatsApp or Truecaller need many of these, so the same access counts for far less there
        val outside = app.isSideloaded
        if (outside) add(
            "SIDELOADED_UNVERIFIED_SOURCE", "Not Installed From an App Store",
            "This app came from a browser, a message or a file. If you did not install it yourself, remove it.",
            ThreatLevel.WARNING, 20, "Installer: ${app.installer ?: "unknown"}"
        )
        val readsSms = has("READ_SMS") || has("RECEIVE_SMS")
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
            "It is off now. Do not turn it on if the app asks.",
            if (outside) ThreatLevel.HIGH else ThreatLevel.INFORMATIONAL, if (outside) 30 else 5
        )
        if (app.declaresDeviceAdmin) add(
            "DEVICE_ADMIN_PRIVILEGE", "Can Ask to Be Device Administrator",
            "An administrator can lock the phone or make the app hard to remove.",
            if (outside) ThreatLevel.HIGH else ThreatLevel.INFORMATIONAL, if (outside) 25 else 5
        )
        if (has("SYSTEM_ALERT_WINDOW") && outside) add(
            "SCREEN_OVERLAY_TAPJACKING", "Can Draw Over Other Apps",
            "It could show a fake screen on top of your bank app.", ThreatLevel.WARNING, 10
        )
        if (has("REQUEST_INSTALL_PACKAGES") && outside) add(
            "PACKAGE_INSTALLER_DROPPER", "Can Install Other Apps",
            "It may ask to install more APK files.", ThreatLevel.WARNING, 10
        )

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
