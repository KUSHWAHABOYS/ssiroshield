package org.nexus.shield.service.notification

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.app.NotificationCompat
import org.nexus.shield.BuildConfig
import org.nexus.shield.MainActivity
import org.nexus.shield.R
import org.nexus.shield.core.Protection
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.data.repository.ThreatHistoryRepository
import java.util.concurrent.Executors

/** Checks incoming message notifications on the phone and warns about likely fraud. Nothing is uploaded. */
class NotificationScamListener : NotificationListenerService() {

    private val worker = Executors.newSingleThreadExecutor()

    /** Messages already checked: apps post the same notification again and again. */
    private val seen = object : LinkedHashMap<String, Boolean>() {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>) = size > 200
    }

    companion object {
        private var prefs: SharedPreferences? = null

        fun init(context: Context) {
            prefs = context.getSharedPreferences("listener", Context.MODE_PRIVATE)
        }

        /** Replace a scam message's notification with this app's warning. */
        var hideScams: Boolean
            get() = prefs?.getBoolean("hide", true) ?: true
            set(value) { prefs?.edit()?.putBoolean("hide", value)?.apply() }

        private const val ALERT_CHANNEL_ID = "nexus_scam_alerts"
        private val MESSAGE_APPS = setOf(
            "com.whatsapp", "com.whatsapp.w4b", "org.telegram.messenger", "com.truecaller",
            "com.google.android.apps.messaging", "com.samsung.android.messaging", "com.android.mms",
            "com.android.messaging", "com.oneplus.mms", "com.coloros.mms", "com.google.android.gm",
            "com.facebook.orca", "com.instagram.android"
        )
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onDestroy() {
        worker.shutdown()
        super.onDestroy()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val pkg = sbn?.packageName ?: return
        if (pkg == packageName) return
        val isTest = BuildConfig.DEBUG && pkg == "com.android.shell" // lets the device test post a message
        if (!isTest && pkg !in MESSAGE_APPS && !pkg.contains("sms") && !pkg.contains("messaging")) return
        val notification = sbn.notification ?: return
        if (notification.flags and Notification.FLAG_GROUP_SUMMARY != 0) return

        val extras = notification.extras ?: return
        val sender = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val text = (extras.getCharSequence(Notification.EXTRA_BIG_TEXT) ?: extras.getCharSequence(Notification.EXTRA_TEXT))
            ?.toString().orEmpty()
        if (text.length < 12) return
        val key = "$pkg|$text"

        worker.execute {
            if (seen.put(key, true) == null) {
                val report = Protection.checkMessage(text)
                if (report.threatLevel == ThreatLevel.CRITICAL || report.threatLevel == ThreatLevel.HIGH) {
                    ThreatHistoryRepository.recordMessage(report, sender)
                    // Our own alert takes its place. A group keeps its notification, since it may hold other people's messages.
                    if (hideScams && !extras.getBoolean(Notification.EXTRA_IS_GROUP_CONVERSATION)) cancelNotification(sbn.key)
                    postScamWarning(sender, key.hashCode(), report.detectedScamTypes.firstOrNull())
                }
            }
        }
    }

    private fun postScamWarning(source: String, id: Int, kind: String?) {
        val intent = Intent(this, MainActivity::class.java).putExtra(MainActivity.EXTRA_OPEN_HISTORY, true)
        val pendingIntent = PendingIntent.getActivity(
            this, 2, intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val body = "सावधान! '$source' का मैसेज ठगी जैसा लगता है" + (if (kind != null) " ($kind)" else "") +
            "। लिंक न खोलें, कॉल न करें, OTP/PIN न दें।"

        val notification = NotificationCompat.Builder(this, ALERT_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("⚠️ Fraud alert")
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .build()

        getSystemService(NotificationManager::class.java)?.notify(id, notification)
    }

    private fun createNotificationChannel() {
        run {
            val channel = NotificationChannel(
                ALERT_CHANNEL_ID,
                "Cyber Scam Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Warns immediately when phishing or cyber fraud messages arrive"
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }
    }
}
