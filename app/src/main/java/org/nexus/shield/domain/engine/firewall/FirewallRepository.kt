package org.nexus.shield.domain.engine.firewall

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.nexus.shield.core.model.FirewallLogEntry
import org.nexus.shield.core.util.SecurityUtils
import java.util.concurrent.atomic.AtomicLong

object FirewallRepository {

    private var prefs: SharedPreferences? = null
    private val nextId = AtomicLong()

    private val _logs = MutableStateFlow<List<FirewallLogEntry>>(emptyList())
    val logs: StateFlow<List<FirewallLogEntry>> = _logs.asStateFlow()

    private val _blocklist = MutableStateFlow<Set<String>>(emptySet())
    val blocklist: StateFlow<Set<String>> = _blocklist.asStateFlow()

    private val _allowlist = MutableStateFlow<Set<String>>(emptySet())
    val allowlist: StateFlow<Set<String>> = _allowlist.asStateFlow()

    @Volatile
    var blockAds: Boolean = true
        set(value) {
            field = value
            prefs?.edit()?.putBoolean("block_ads", value)?.apply()
        }

    @Volatile
    var upstreamDnsServer: String = SafeDns.CLOUDFLARE.ip
        set(value) {
            field = value
            prefs?.edit()?.putString("dns", value)?.apply()
        }

    /** The user turned the firewall on, so it should come back after a restart. */
    @Volatile
    var keepOn: Boolean = false
        set(value) {
            field = value
            prefs?.edit()?.putBoolean("keep_on", value)?.apply()
        }

    fun init(context: Context) {
        val p = context.getSharedPreferences("firewall", Context.MODE_PRIVATE)
        _blocklist.value = p.getStringSet("block", emptySet())!!.toSet()
        _allowlist.value = p.getStringSet("allow", emptySet())!!.toSet()
        blockAds = p.getBoolean("block_ads", true)
        upstreamDnsServer = p.getString("dns", null).takeIf { ip -> SafeDns.FILTERING.any { it.ip == ip } } ?: SafeDns.CLOUDFLARE.ip
        keepOn = p.getBoolean("keep_on", false)
        prefs = p
    }

    fun addLog(domain: String, isBlocked: Boolean, reason: String) {
        val entry = FirewallLogEntry(
            id = nextId.incrementAndGet(),
            queriedDomain = domain,
            isBlocked = isBlocked,
            reason = reason
        )
        _logs.update { (listOf(entry) + it).take(100) }
    }

    fun isUserBlocked(domain: String): Boolean = SecurityUtils.matchesDomain(domain, _blocklist.value)
    fun isUserAllowed(domain: String): Boolean = SecurityUtils.matchesDomain(domain, _allowlist.value)

    /** Returns false when the text is not a domain name. */
    fun addUserBlock(input: String): Boolean {
        val domain = SecurityUtils.cleanDomain(input) ?: return false
        _allowlist.update { it - domain }
        _blocklist.update { it + domain }
        saveRules()
        return true
    }

    fun removeUserBlock(domain: String) {
        _blocklist.update { it - domain }
        saveRules()
    }

    fun addUserAllow(input: String): Boolean {
        val domain = SecurityUtils.cleanDomain(input) ?: return false
        _blocklist.update { it - domain }
        _allowlist.update { it + domain }
        saveRules()
        return true
    }

    fun removeUserAllow(domain: String) {
        _allowlist.update { it - domain }
        saveRules()
    }

    private fun saveRules() {
        prefs?.edit()?.putStringSet("block", _blocklist.value)?.putStringSet("allow", _allowlist.value)?.apply()
    }
}
