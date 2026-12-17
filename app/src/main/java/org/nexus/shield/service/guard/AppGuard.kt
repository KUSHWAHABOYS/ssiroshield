package org.nexus.shield.service.guard

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.VpnService
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import org.nexus.shield.MainActivity
import org.nexus.shield.R
import org.nexus.shield.core.Protection
import org.nexus.shield.core.model.ApkSecurityReport
import org.nexus.shield.data.repository.ThreatHistoryRepository
import org.nexus.shield.domain.engine.apk.ApkSecurityAnalyzer
import org.nexus.shield.domain.engine.apk.isThreat
import org.nexus.shield.domain.engine.firewall.FirewallRepository
import org.nexus.shield.service.vpn.NexusDnsVpnService
import java.util.concurrent.Executors

/** Checks every newly installed or updated app and warns about dangerous ones, without the user asking. */
object AppGuard {

    private const val CHANNEL = "nexus_app_alerts"
    private const val JOB_ID = 77
    private const val SIX_HOURS = 6L * 60 * 60 * 1000
    private val worker = Executors.newSingleThreadExecutor()

    fun start(app: Context) {
        app.getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "Dangerous app alerts", NotificationManager.IMPORTANCE_HIGH)
        )
        // At once while this app's process runs, which the firewall or message alerts keep alive
        ContextCompat.registerReceiver(app, object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                val name = intent.data?.schemeSpecificPart ?: return
                worker.execute { check(app, name) }
            }
        }, IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply { addDataScheme("package") }, ContextCompat.RECEIVER_NOT_EXPORTED)

        // And every six hours even when it does not
        val jobs = app.getSystemService(JobScheduler::class.java)
        if (jobs.getPendingJob(JOB_ID) == null) jobs.schedule(
            JobInfo.Builder(JOB_ID, ComponentName(app, GuardJob::class.java)).setPeriodic(SIX_HOURS).setPersisted(true).build()
        )
    }

    private fun check(context: Context, packageName: String) {
        try {
            ApkSecurityAnalyzer(context).scanApp(packageName)?.let { alertOnce(context, it) }
        } catch (e: Exception) {
            Log.e("NexusShield", "Could not check $packageName", e)
        }
    }

    fun checkAll(context: Context) =
        ApkSecurityAnalyzer(context).scanInstalledApps().filter { it.isThreat }.forEach { alertOnce(context, it) }

    /** One alert for each version and danger level of an app. */
    private fun alertOnce(context: Context, report: ApkSecurityReport) {
        if (!report.isThreat || report.packageName == context.packageName) return
        val prefs = context.getSharedPreferences("guard", Context.MODE_PRIVATE)
        val mark = "${report.versionCode}:${report.threatLevel}"
        synchronized(this) {
            if (prefs.getString(report.packageName, null) == mark) return
            prefs.edit().putString(report.packageName, mark).apply()
        }
        ThreatHistoryRepository.recordApp(report)

        val reason = report.indicators.maxByOrNull { it.level.severityOrder }?.title.orEmpty()
        val body = "'${report.appName}' खतरनाक लग रहा है ($reason)। इसे न खोलें। देखने और हटाने के लिए यहाँ दबाएँ।"
        val open = PendingIntent.getActivity(
            context, report.packageName.hashCode(),
            Intent(context, MainActivity::class.java).putExtra(MainActivity.EXTRA_OPEN_APP, report.packageName),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        context.getSystemService(NotificationManager::class.java).notify(
            report.packageName.hashCode(),
            NotificationCompat.Builder(context, CHANNEL)
                .setSmallIcon(R.drawable.ic_stat_shield)
                .setContentTitle("⚠️ Dangerous app")
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setContentIntent(open)
                .setAutoCancel(true)
                .build()
        )
    }
}

/** Runs in the background: checks apps, and refreshes the lists when they are a week old. */
class GuardJob : JobService() {

    override fun onStartJob(params: JobParameters): Boolean {
        Thread {
            runCatching { refreshLists() }
            runCatching { AppGuard.checkAll(applicationContext) }
            jobFinished(params, false)
        }.start()
        return true
    }

    override fun onStopJob(params: JobParameters) = false

    private fun refreshLists() {
        val week = 7L * 24 * 60 * 60 * 1000
        if (System.currentTimeMillis() - Protection.threats.getFeedStatus().updatedAt < week) return
        val network = getSystemService(ConnectivityManager::class.java)
        // The phishing list is 11 MB, so it waits for Wi-Fi
        if (network.activeNetwork == null || network.isActiveNetworkMetered) return
        runCatching { Protection.malware.update() }
        Protection.threats.update()
    }
}

/** Turns the firewall back on after a restart or an update of this app, if the user had it on. */
class RestartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        try {
            if (FirewallRepository.keepOn && VpnService.prepare(context) == null) NexusDnsVpnService.start(context)
        } catch (e: Exception) {
            Log.e("NexusShield", "Could not restart the firewall", e)
        }
    }
}
