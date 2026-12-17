package org.nexus.shield.domain.engine.apk

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import org.nexus.shield.core.Protection
import org.nexus.shield.core.model.ApkSecurityReport
import org.nexus.shield.core.model.ThreatLevel
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap

val ApkSecurityReport.isThreat: Boolean
    get() = threatLevel == ThreatLevel.CRITICAL || threatLevel == ThreatLevel.HIGH

class ApkSecurityAnalyzer(private val context: Context) {

    companion object {
        val VERIFIED_STORES = setOf(
            "com.android.vending", "com.google.android.feedback",
            "com.sec.android.app.samsungapps", "com.amazon.venezia",
            "com.xiaomi.mipicks", "com.xiaomi.market", "com.heytap.market", "com.oppo.market",
            "com.vivo.appstore", "com.huawei.appmarket", "com.indus.appstore", "org.fdroid.fdroid"
        )

        /** Copied from an old phone: not proof of a store, but not a file from a message either. */
        private val TRANSFER_TOOLS = setOf(
            "com.google.android.apps.restore", "com.sec.android.easyMover", "com.miui.huanji",
            "com.coloros.backuprestore", "com.oneplus.backuprestore", "com.vivo.easyshare", "com.huawei.KoBackup"
        )
        private const val ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
        private const val DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
        private const val NOTIFICATIONS = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
        private const val AOSP_TEST_KEY = "61ed377e85d386a8dfee6b864bd85b0bfaa5af81"

        @Suppress("DEPRECATION")
        private val SIGNATURES =
            if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        private val DETAILS = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or SIGNATURES

        /** Opening an APK is slow, so each version of a file is opened once. */
        private val inspected = ConcurrentHashMap<String, ApkFindings>()
    }

    private val pm = context.packageManager

    /** All installed apps, most risky first. Slow: call from a background thread. */
    fun scanInstalledApps(): List<ApkSecurityReport> {
        val accessibilityOn = enabledAccessibilityPackages()
        return pm.getInstalledPackages(0)
            .filter { it.packageName != context.packageName }
            .mapNotNull { analyze(it, accessibilityOn) }
            .sortedWith(compareByDescending<ApkSecurityReport> { it.riskScore }.thenBy { it.isSystemApp }.thenBy { it.appName.lowercase() })
    }

    /** One installed app, or null when it is gone. */
    fun scanApp(packageName: String): ApkSecurityReport? = try {
        analyze(pm.getPackageInfo(packageName, 0), enabledAccessibilityPackages())
    } catch (e: PackageManager.NameNotFoundException) {
        null
    }

    private fun analyze(basic: PackageInfo, accessibilityOn: Set<String>): ApkSecurityReport? {
        val isSystem = isSystem(basic.applicationInfo)
        // System apps are not scored, so skip their details
        val info = if (isSystem) basic else try {
            pm.getPackageInfo(basic.packageName, DETAILS)
        } catch (e: Exception) { basic }
        val installer = if (isSystem) null else installerOf(info.packageName)
        val fromStore = isSystem || installer in VERIFIED_STORES
        val findings = if (fromStore) ApkFindings() else inspect(info)
        return report(
            info, isSystem, installer, accessibilityOn, findings,
            hasIcon = pm.getLaunchIntentForPackage(info.packageName) != null
        )
    }

    private fun inspect(info: PackageInfo): ApkFindings {
        val file = File(info.applicationInfo?.sourceDir ?: return ApkFindings())
        return inspected.getOrPut("${file.path}|${file.length()}|${info.lastUpdateTime}") {
            try { ApkInspector.inspect(file) } catch (e: Exception) { ApkFindings() }
        }
    }

    /** Checks an APK file before it is installed. Returns null when the file is not a readable APK. */
    fun scanApkFile(uri: Uri): ApkSecurityReport? {
        val copy = File(context.cacheDir, "scan-${System.nanoTime()}.apk")
        return try {
            val input = context.contentResolver.openInputStream(uri) ?: return null
            input.use { source -> copy.outputStream().use { source.copyTo(it) } }
            val info = pm.getPackageArchiveInfo(copy.path, DETAILS)
                ?: pm.getPackageArchiveInfo(copy.path, DETAILS and SIGNATURES.inv()) ?: return null
            info.applicationInfo?.apply {
                sourceDir = copy.path
                publicSourceDir = copy.path
            }
            report(info, false, "APK file", emptySet(), ApkInspector.inspect(copy), hasIcon = null)
        } catch (e: Exception) {
            null
        } finally {
            copy.delete()
        }
    }

    private fun report(
        info: PackageInfo, isSystem: Boolean, installer: String?, accessibilityOn: Set<String>,
        findings: ApkFindings, hasIcon: Boolean?
    ): ApkSecurityReport? {
        val appInfo = info.applicationInfo ?: return null
        val label = appInfo.loadLabel(pm).toString()
        val permissions = info.requestedPermissions?.toList().orEmpty()
        val isSideloaded = !isSystem && installer !in VERIFIED_STORES
        // Services and receivers declare these; an app never lists them as requested permissions
        val hasAccessibility = info.services?.any { it.permission == ACCESSIBILITY } == true
        val hasAdmin = info.receivers?.any { it.permission == DEVICE_ADMIN } == true
        val certificates = if (isSystem) emptyList() else certificatesOf(info)
        val certHashes = certificates.map { ApkInspector.hex(MessageDigest.getInstance("SHA-1").digest(it)) }
        val db = Protection.malware

        val (level, score, indicators) = AppRiskRules.score(
            AppFacts(
                isSystem = isSystem,
                label = label,
                isSideloaded = isSideloaded && installer !in TRANSFER_TOOLS,
                installer = installer,
                permissions = permissions.toSet(),
                declaresAccessibility = hasAccessibility,
                accessibilityOn = info.packageName in accessibilityOn,
                declaresDeviceAdmin = hasAdmin,
                readsNotifications = info.services?.any { it.permission == NOTIFICATIONS } == true,
                hasIcon = hasIcon,
                targetSdk = appInfo.targetSdkVersion,
                isTestSigned = AOSP_TEST_KEY in certHashes || certificates.any(::isDebugCertificate),
                knownMalware = db.byFileHash(findings.sha256) ?: db.byFileHash(findings.sha1),
                knownSpyware = if (isSystem) null
                    else certHashes.firstNotNullOfOrNull(db::byCertificate) ?: db.byPackage(info.packageName),
                findings = findings
            )
        )
        return ApkSecurityReport(
            packageName = info.packageName,
            appName = label,
            versionName = info.versionName ?: "?",
            versionCode = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else @Suppress("DEPRECATION") info.versionCode.toLong(),
            isSystemApp = isSystem,
            installerSource = installer,
            isSideloaded = isSideloaded,
            sha256Fingerprint = findings.sha256,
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

    @Suppress("DEPRECATION")
    private fun certificatesOf(info: PackageInfo): List<ByteArray> {
        val signatures = if (Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.let { if (it.hasMultipleSigners()) it.apkContentsSigners else it.signingCertificateHistory }
        } else info.signatures
        return signatures?.map { it.toByteArray() }.orEmpty()
    }

    private fun isDebugCertificate(bytes: ByteArray): Boolean = try {
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
        "CN=Android Debug" in cert.subjectX500Principal.name
    } catch (e: Exception) {
        false
    }

    /** SHA-256 of an installed app's file, computed only when the user opens an app's details. */
    fun fingerprint(packageName: String): String? = try {
        ApkInspector.hex(
            MessageDigest.getInstance("SHA-256").also { digest ->
                File(pm.getApplicationInfo(packageName, 0).sourceDir).inputStream().use { input ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        digest.update(buffer, 0, n)
                    }
                }
            }.digest()
        )
    } catch (e: Exception) {
        null
    }

    fun riskyAppCount(): Int = scanInstalledApps().count { it.isThreat }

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
}
