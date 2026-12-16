package org.nexus.shield.data.threat

import android.content.Context
import org.nexus.shield.core.util.SecurityUtils
import org.nexus.shield.domain.engine.url.UrlSecurityAnalyzer
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

data class FeedStatus(val domainCount: Int, val updatedAt: Long, val isStale: Boolean)

/**
 * Known phishing domains from the public Phishing.Database project (MIT licence).
 * A copy ships inside the app, so it works offline. The user can download a newer one.
 * Only the list is downloaded; nothing about the user is sent.
 */
class ThreatIntelligenceRepository(private val context: Context) {

    companion object {
        private const val FEED_URL =
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"
        private const val BUNDLED_AT = 1797379200000L // 16 Dec 2026
        private const val STALE_AFTER = 14L * 24 * 60 * 60 * 1000
        private const val MIN_VALID_SIZE = 50_000
    }

    private val file = File(context.filesDir, "threat_domains.bin")
    private val loadLock = Any()

    @Volatile
    private var loaded: DomainHashes? = null

    private fun domains(): DomainHashes = loaded ?: synchronized(loadLock) {
        loaded ?: load().also { loaded = it }
    }

    private fun load(): DomainHashes {
        try {
            if (file.exists()) {
                val saved = DomainHashes.fromBytes(file.readBytes())
                if (saved.size >= MIN_VALID_SIZE) return saved
            }
        } catch (e: Exception) {
            // Fall through to the bundled copy
        }
        return try {
            DomainHashes.fromBytes(context.assets.open("threat_domains.bin").use { it.readBytes() })
        } catch (e: Exception) {
            DomainHashes.EMPTY
        }
    }

    fun isMalicious(host: String): Boolean {
        // Official sites, and hosts that everyone shares (docs.google.com), are never blocked as a whole
        if (UrlSecurityAnalyzer.isNeverBlocked(host)) return false
        val list = domains()
        return SecurityUtils.domainAndParents(host).any { it !in UrlSecurityAnalyzer.SHARED_HOSTS && it in list }
    }

    fun getFeedStatus(): FeedStatus {
        val at = if (file.exists()) file.lastModified() else BUNDLED_AT
        return FeedStatus(domains().size, at, System.currentTimeMillis() - at > STALE_AFTER)
    }

    /** Downloads a new list. Call from a background thread. Throws when it fails; the old list stays in use. */
    fun update(): FeedStatus {
        val connection = URL(FEED_URL).openConnection() as HttpURLConnection
        connection.connectTimeout = 15_000
        connection.readTimeout = 30_000
        try {
            check(connection.responseCode == 200) { "HTTP ${connection.responseCode}" }
            val fresh = DomainHashes.fromText(connection.inputStream)
            check(fresh.size >= MIN_VALID_SIZE) { "List is incomplete" }
            val tmp = File(context.filesDir, "threat_domains.tmp")
            tmp.writeBytes(fresh.toBytes())
            check(tmp.renameTo(file)) { "Could not save the list" }
            loaded = fresh
        } finally {
            connection.disconnect()
        }
        return getFeedStatus()
    }
}
