package org.nexus.shield.domain.engine.privacy

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.provider.Settings
import org.nexus.shield.core.model.PrivacyAuditItem
import org.nexus.shield.core.model.ThreatLevel

class PrivacyGuardAnalyzer(private val context: Context) {

    fun performPrivacyAudit(): List<PrivacyAuditItem> {
        val pm = context.packageManager
        val packages = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        val accessibilityPackages = Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            .orEmpty().split(':').map { it.substringBefore('/') }.toSet()

        val cameraApps = mutableListOf<String>()
        val micApps = mutableListOf<String>()
        val locationApps = mutableListOf<String>()
        val smsApps = mutableListOf<String>()
        val contactsApps = mutableListOf<String>()
        val accessibilityApps = mutableListOf<String>()

        for (pkg in packages) {
            val appInfo = pkg.applicationInfo ?: continue
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (isSystem) continue // Focus on third-party user apps

            val label = appInfo.loadLabel(pm).toString()
            if (pkg.packageName in accessibilityPackages) accessibilityApps.add(label)
            val perms = grantedPermissions(pkg)

            if (perms.contains("android.permission.CAMERA")) cameraApps.add(label)
            if (perms.contains("android.permission.RECORD_AUDIO")) micApps.add(label)
            if (perms.contains("android.permission.ACCESS_FINE_LOCATION")) locationApps.add(label)
            if ("android.permission.READ_SMS" in perms || "android.permission.RECEIVE_SMS" in perms) smsApps.add(label)
            if (perms.contains("android.permission.READ_CONTACTS")) contactsApps.add(label)
        }

        return listOf(
            PrivacyAuditItem(
                permissionName = "android.permission.BIND_ACCESSIBILITY_SERVICE",
                friendlyName = "Accessibility Services",
                iconName = "accessibility",
                riskTier = ThreatLevel.CRITICAL,
                description = "Grants full visibility into screen content and ability to simulate taps without confirmation. Highly targeted by Android banking Trojans.",
                grantedAppsCount = accessibilityApps.size,
                apps = accessibilityApps
            ),
            PrivacyAuditItem(
                permissionName = "android.permission.READ_SMS",
                friendlyName = "SMS & 2FA OTP Interception",
                iconName = "sms",
                riskTier = ThreatLevel.CRITICAL,
                description = "Allows reading private messages and one-time verification passwords (OTPs) used for banking authentication.",
                grantedAppsCount = smsApps.size,
                apps = smsApps
            ),
            PrivacyAuditItem(
                permissionName = "android.permission.RECORD_AUDIO",
                friendlyName = "Microphone Access",
                iconName = "mic",
                riskTier = ThreatLevel.HIGH,
                description = "Can record sound through the microphone.",
                grantedAppsCount = micApps.size,
                apps = micApps
            ),
            PrivacyAuditItem(
                permissionName = "android.permission.CAMERA",
                friendlyName = "Camera Access",
                iconName = "camera",
                riskTier = ThreatLevel.HIGH,
                description = "Allows capturing photos or video streams from front and rear cameras.",
                grantedAppsCount = cameraApps.size,
                apps = cameraApps
            ),
            PrivacyAuditItem(
                permissionName = "android.permission.ACCESS_FINE_LOCATION",
                friendlyName = "Precise GPS Location",
                iconName = "location",
                riskTier = ThreatLevel.WARNING,
                description = "Tracks physical coordinates and real-time movement history.",
                grantedAppsCount = locationApps.size,
                apps = locationApps
            ),
            PrivacyAuditItem(
                permissionName = "android.permission.READ_CONTACTS",
                friendlyName = "Contact Address Book",
                iconName = "contacts",
                riskTier = ThreatLevel.WARNING,
                description = "Reads names, phone numbers, and emails of personal connections (often harvested by predatory loan apps for harassment).",
                grantedAppsCount = contactsApps.size,
                apps = contactsApps
            )
        )
    }

    /** Only permissions the user has actually allowed. */
    private fun grantedPermissions(pkg: PackageInfo): Set<String> {
        val names = pkg.requestedPermissions ?: return emptySet()
        val flags = pkg.requestedPermissionsFlags ?: return emptySet()
        return names.filterIndexed { i, _ -> flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0 }.toSet()
    }
}
