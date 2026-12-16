package org.nexus.shield.data.repository

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

data class Stats(val threatsFound: Int = 0, val itemsScanned: Int = 0, val domainsBlocked: Int = 0)

/** Real counters, saved on the phone. */
object ProtectionStats {
    private var prefs: SharedPreferences? = null
    private val _stats = MutableStateFlow(Stats())
    val stats: StateFlow<Stats> = _stats.asStateFlow()

    fun init(context: Context) {
        val p = context.getSharedPreferences("stats", Context.MODE_PRIVATE)
        prefs = p
        _stats.value = Stats(p.getInt("threats", 0), p.getInt("scanned", 0), p.getInt("blocked", 0))
    }

    fun onScanned(isThreat: Boolean) = change {
        it.copy(itemsScanned = it.itemsScanned + 1, threatsFound = it.threatsFound + if (isThreat) 1 else 0)
    }

    fun onDomainBlocked() = change { it.copy(domainsBlocked = it.domainsBlocked + 1) }

    private fun change(f: (Stats) -> Stats) {
        _stats.update(f)
        val s = _stats.value
        prefs?.edit()?.putInt("threats", s.threatsFound)?.putInt("scanned", s.itemsScanned)
            ?.putInt("blocked", s.domainsBlocked)?.apply()
    }
}
