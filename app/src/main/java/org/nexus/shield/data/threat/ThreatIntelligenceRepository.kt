package org.nexus.shield.data.threat

import android.content.Context
import org.nexus.shield.core.util.SecurityUtils
import org.nexus.shield.domain.engine.url.UrlSecurityAnalyzer
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

data class FeedStatus(val domainCount: Int, val adCount: Int, val updatedAt: Long, val isStale: Boolean)

/** A domain list that ships inside the app and can be replaced by a newer download. */
private class DomainList(private val context: Context, private val asset: String, private val url: String?, private val minSize: Int) {
    private val file = File(context.filesDir, asset)

    @Volatile
    private var loaded: DomainHashes? = null

    val downloadedAt: Long? get() = if (file.exists()) file.lastModified() else null

    fun get(): DomainHashes = loaded ?: synchronized(this) { loaded ?: load().also { loaded = it } }

    private fun load(): DomainHashes {
        if (file.exists()) {
            val saved = runCatching { DomainHashes.fromBytes(file.readBytes()) }.getOrNull()
            if (saved != null && saved.size >= minSize) return saved
        }
        return DomainHashes.fromBytes(context.assets.open(asset).use { it.readBytes() })
    }

    fun update() {
        val connection = URL(url).openConnection() as HttpURLConnection
        connection.connectTimeout = 15_000
        connection.readTimeout = 30_000
        try {
            check(connection.responseCode == 200) { "HTTP ${connection.responseCode}" }
            val fresh = DomainHashes.fromText(connection.inputStream)
            check(fresh.size >= minSize) { "List is incomplete" }
            val tmp = File(context.filesDir, "$asset.tmp")
            tmp.writeBytes(fresh.toBytes())
            check(tmp.renameTo(file)) { "Could not save the list" }
            loaded = fresh
        } finally {
            connection.disconnect()
        }
    }
}

/** Phishing and advertising sites. Only the lists are downloaded; nothing about the user is sent. */
class ThreatIntelligenceRepository(context: Context) {

    companion object {
        private const val RAW = "https://raw.githubusercontent.com"
        private const val BUNDLED_AT = 1797379200000L // 16 Dec 2026
        private const val STALE_AFTER = 14L * 24 * 60 * 60 * 1000
    }

    private val phishing = DomainList(
        context, "threat_domains.bin", "$RAW/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt", 50_000
    )
    private val ads = DomainList(context, "ads.bin", "$RAW/StevenBlack/hosts/master/hosts", 20_000)

    /** The world's most visited sites. Public lists sometimes name one by mistake. */
    private val popular = DomainList(context, "popular.bin", null, 1)

    fun isMalicious(host: String): Boolean = !UrlSecurityAnalyzer.isNeverBlocked(host) && isListed(host, phishing)

    fun isAd(host: String): Boolean = isListed(host, ads)

    private fun isListed(host: String, list: DomainList): Boolean {
        val entries = list.get()
        return SecurityUtils.domainAndParents(host)
            .any { it !in UrlSecurityAnalyzer.SHARED_HOSTS && it in entries && it.removePrefix("www.") !in popular.get() }
    }

    fun getFeedStatus(): FeedStatus {
        val at = phishing.downloadedAt ?: BUNDLED_AT
        return FeedStatus(phishing.get().size, ads.get().size, at, System.currentTimeMillis() - at > STALE_AFTER)
    }

    /** Call from a background thread. Throws when a download fails; the old list stays in use. */
    fun update(): FeedStatus {
        ads.update()
        phishing.update()
        return getFeedStatus()
    }
}
