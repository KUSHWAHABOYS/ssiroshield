package org.nexus.shield.service.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.nexus.shield.MainActivity
import org.nexus.shield.R
import org.nexus.shield.core.Protection
import org.nexus.shield.data.repository.ProtectionStats
import org.nexus.shield.domain.engine.firewall.DnsPacket
import org.nexus.shield.domain.engine.firewall.FirewallRepository
import org.nexus.shield.domain.engine.firewall.SafeDns
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

class NexusDnsVpnService : VpnService() {

    companion object {
        const val ACTION_START = "org.nexus.shield.vpn.START"
        const val ACTION_STOP = "org.nexus.shield.vpn.STOP"
        private const val NOTIFICATION_CHANNEL_ID = "nexus_firewall_channel"
        private const val NOTIFICATION_ID = 1001

        // The DNS address must differ from the tunnel's own address, or Android never sends lookups into the tunnel
        private const val TUNNEL_ADDRESS = "10.111.222.1"
        private const val DNS_ADDRESS = "10.111.222.2"

        private val _isVpnRunning = MutableStateFlow(false)
        val isVpnRunning: StateFlow<Boolean> = _isVpnRunning.asStateFlow()

        fun start(context: Context) = ContextCompat.startForegroundService(
            context, Intent(context, NexusDnsVpnService::class.java).setAction(ACTION_START)
        )

        fun stop(context: Context) {
            context.startService(Intent(context, NexusDnsVpnService::class.java).setAction(ACTION_STOP))
        }
    }

    /** One running tunnel with its own streams and threads, so a restart never mixes with an old one. */
    private inner class Tunnel(val fd: ParcelFileDescriptor) {
        val out = FileOutputStream(fd.fileDescriptor)
        val workers = ThreadPoolExecutor(
            2, 32, 15, TimeUnit.SECONDS, SynchronousQueue(), ThreadPoolExecutor.DiscardPolicy()
        )

        @Volatile
        var open = true

        fun send(packet: ByteArray) {
            try {
                synchronized(out) { if (open) out.write(packet) }
            } catch (e: IOException) {
                // The tunnel was closed
            }
        }

        fun close() {
            open = false
            workers.shutdownNow()
            try { fd.close() } catch (e: IOException) { }
        }
    }

    private var tunnel: Tunnel? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            FirewallRepository.keepOn = false
            stopVpn()
            return START_NOT_STICKY
        }
        startVpn()
        return if (tunnel != null) START_STICKY else START_NOT_STICKY
    }

    private fun startVpn() {
        try {
            ServiceCompat.startForeground(
                this, NOTIFICATION_ID, buildNotification(),
                if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
            )
        } catch (e: Exception) {
            Log.e("NexusShield", "Could not start in the foreground", e)
            stopVpn()
            return
        }
        if (tunnel != null) return

        val fd = try {
            // Also claims the VPN slot again after a restart or after another VPN was used
            check(prepare(this) == null) { "VPN permission is missing" }
            val builder = Builder()
                .setSession("Nexus Shield DNS Firewall")
                .addAddress(TUNNEL_ADDRESS, 32)
                .addDnsServer(DNS_ADDRESS)
                .addRoute(DNS_ADDRESS, 32)
                // Without this Android cuts off all IPv6 traffic while the firewall is on (Jio and Airtel use IPv6)
                .allowFamily(OsConstants.AF_INET)
                .allowFamily(OsConstants.AF_INET6)
                .setMtu(1500)
                .setBlocking(true)
            if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
            builder.establish()
        } catch (e: Exception) {
            Log.e("NexusShield", "Could not start the firewall", e)
            null
        }
        if (fd == null) { // permission missing, or another VPN is set as always-on
            stopVpn()
            return
        }
        val t = Tunnel(fd)
        tunnel = t
        _isVpnRunning.value = true
        FirewallRepository.keepOn = true
        Thread({ readLoop(t) }, "NexusDnsFirewall").start()
    }

    private fun stopVpn() {
        tunnel?.close()
        tunnel = null
        _isVpnRunning.value = false
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** Called when the user turns the VPN off in system settings or starts another VPN. */
    override fun onRevoke() {
        FirewallRepository.keepOn = false
        stopVpn()
    }

    private fun readLoop(t: Tunnel) {
        val buffer = ByteArray(32767)
        try {
            FileInputStream(t.fd.fileDescriptor).let { input ->
                while (t.open) {
                    val length = input.read(buffer)
                    if (length < 0) break
                    if (length > 0) DnsPacket.parse(buffer, length)?.let { query -> t.workers.execute { handle(t, query) } }
                }
            }
        } catch (e: IOException) {
            // The tunnel was closed
        }
    }

    private fun handle(t: Tunnel, query: DnsPacket.Query) {
        val domain = query.domain
        val blockedAs = when {
            FirewallRepository.isUserAllowed(domain) -> null
            FirewallRepository.isUserBlocked(domain) -> "Blocked by your rule"
            domain == "use-application-dns.net" -> "Keeps Firefox on this firewall"
            Protection.threats.isMalicious(domain) -> "Known phishing site"
            FirewallRepository.blockAds && Protection.threats.isAd(domain) -> "Ad or tracker"
            else -> null
        }
        if (blockedAs != null) {
            FirewallRepository.addLog(domain, true, blockedAs)
            ProtectionStats.onDomainBlocked()
            t.send(DnsPacket.nxDomain(query))
            return
        }
        val answer = SafeDns.resolve(query.dns, FirewallRepository.upstreamDnsServer)
        if (answer == null) {
            FirewallRepository.addLog(domain, false, "No answer from DNS server")
            t.send(DnsPacket.servFail(query))
            return
        }
        if (answer.blockedBy != null) {
            FirewallRepository.addLog(domain, true, "Harmful site (${answer.blockedBy})")
            ProtectionStats.onDomainBlocked()
            t.send(DnsPacket.nxDomain(query))
        } else {
            FirewallRepository.addLog(domain, false, "Allowed")
            t.send(DnsPacket.reply(query, answer.dns))
        }
    }

    private fun createNotificationChannel() {
        run {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "DNS Firewall Protection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Monitors and filters malicious DNS requests locally"
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val intent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, NexusDnsVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setContentTitle("Firewall is on")
            .setContentText("Fake sites and ads are being blocked")
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentIntent(pendingIntent)
            .addAction(0, "Turn off", stopIntent)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        tunnel?.close()
        tunnel = null
        _isVpnRunning.value = false
        super.onDestroy()
    }
}
