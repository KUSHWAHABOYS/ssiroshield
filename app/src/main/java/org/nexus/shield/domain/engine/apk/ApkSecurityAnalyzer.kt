package org.nexus.shield.domain.engine.apk

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import org.nexus.shield.core.model.ApkSecurityReport
import org.nexus.shield.core.model.ThreatLevel
import java.io.File
import java.security.MessageDigest

class ApkSecurityAnalyzer(private val context: Context) {

    companion object {
        val VERIFIED_STORES = setOf(
            "com.android.vending", "com.google.android.feedback",
            "com.sec.android.app.samsungapps", "com.amazon.venezia",
            "com.xiaomi.mipicks", "com.xiaomi.market", "com.heytap.market", "com.oppo.market",
            "com.vivo.appstore", "com.huawei.appmarket", "com.indus.appstore", "org.fdroid.fdroid"
        )
        private const val ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
        private const val DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
        private const val DETAILS =
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS
    }

    private val pm = context.packageManager

    /** All installed apps, most risky first. Slow: call from a background thread. */
    fun scanInstalledApps(): List<ApkSecurityReport> {
        val accessibilityOn = enabledAccessibilityPackages()
        return pm.getInstalledPackages(0)
            .filter { it.packageName != context.packageName }
            .mapNotNull { basic ->
                val isSystem = isSystem(basic.applicationInfo)
                // System apps are not scored, so skip their details
                val info = if (isSystem) basic else try {
                    pm.getPackageInfo(basic.packageName, DETAILS)
                } catch (e: Exception) { basic }
                report(info, isSystem, if (isSystem) null else installerOf(info.packageName), accessibilityOn)
            }
            .sortedWith(compareByDescending<ApkSecurityReport> { it.riskScore }.thenBy { it.isSystemApp }.thenBy { it.appName.lowercase() })
    }

    /** Checks an APK file before it is installed. Returns null when the file is not a readable APK. */
    fun scanApkFile(uri: Uri): ApkSecurityReport? {
        val copy = File(context.cacheDir, "scan.apk")
        return try {
            val input = context.contentResolver.openInputStream(uri) ?: return null
            input.use { source -> copy.outputStream().use { source.copyTo(it) } }
            val info = pm.getPackageArchiveInfo(copy.path, DETAILS) ?: return null
            info.applicationInfo?.apply {
                sourceDir = copy.path
                publicSourceDir = copy.path
            }
            report(info, false, "APK file", emptySet())?.copy(sha256Fingerprint = sha256(copy))
        } catch (e: Exception) {
            null
        } finally {
            copy.delete()
        }
    }

    private fun report(
        info: PackageInfo, isSystem: Boolean, installer: String?, accessibilityOn: Set<String>
    ): ApkSecurityReport? {
        val appInfo = info.applicationInfo ?: return null
        val permissions = info.requestedPermissions?.toList().orEmpty()
        val isSideloaded = !isSystem && installer !in VERIFIED_STORES
        // Services and receivers declare these; an app never lists them as requested permissions
        val hasAccessibility = info.services?.any { it.permission == ACCESSIBILITY } == true
        val hasAdmin = info.receivers?.any { it.permission == DEVICE_ADMIN } == true
        val (level, score, indicators) = AppRiskRules.score(
            AppFacts(
                isSystem, isSideloaded, installer, permissions.toSet(),
                hasAccessibility, info.packageName in accessibilityOn, hasAdmin
            )
        )
        return ApkSecurityReport(
            packageName = info.packageName,
            appName = appInfo.loadLabel(pm).toString(),
            versionName = info.versionName ?: "?",
            versionCode = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else @Suppress("DEPRECATION") info.versionCode.toLong(),
            isSystemApp = isSystem,
            installerSource = installer,
            isSideloaded = isSideloaded,
            sha256Fingerprint = "",
            requestedPermissions = permissions,
            dangerousPermissions = emptyList(),
            hasAccessibilityService = hasAccessibility,
            hasDeviceAdmin = hasAdmin,
            hasSmsAndInternetCombination = indicators.any { it.id == "SMS_TROJAN_CAPABILITY" },
            threatLevel = level,
            riskScore = score,
            indicators = indicators
        )
    }

    /** Fingerprint of an installed app's file. Computed only when the user opens an app's details. */
    fun fingerprint(packageName: String): String = try {
        sha256(File(pm.getApplicationInfo(packageName, 0).sourceDir))
    } catch (e: Exception) {
        "Not available"
    }

    fun riskyAppCount(): Int = scanInstalledApps().count {
        it.threatLevel == ThreatLevel.CRITICAL || it.threatLevel == ThreatLevel.HIGH
    }

    private fun enabledAccessibilityPackages(): Set<String> =
        Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            .orEmpty().split(':').map { it.substringBefore('/') }.filter { it.isNotEmpty() }.toSet()

    private fun isSystem(info: ApplicationInfo?) = ((info?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) != 0

    private fun installerOf(packageName: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(packageName).installingPackageName
        else @Suppress("DEPRECATION") pm.getInstallerPackageName(packageName)
    } catch (e: Exception) {
        null
    }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
