package org.nexus.shield.data.repository

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import org.nexus.shield.core.model.ApkSecurityReport
import org.nexus.shield.core.model.MessageAnalysisReport
import org.nexus.shield.core.model.ScanResult
import org.nexus.shield.core.model.ThreatCategory
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.core.model.UrlAnalysisReport
import org.nexus.shield.core.util.SecurityUtils
import java.util.UUID

/** Scan history, kept only on this phone. OTPs and card numbers are masked before saving. */
object ThreatHistoryRepository {

    private const val MAX_ITEMS = 200
    private var prefs: SharedPreferences? = null
    private val _scanHistory = MutableStateFlow<List<ScanResult>>(emptyList())
    val scanHistory: StateFlow<List<ScanResult>> = _scanHistory.asStateFlow()

    fun init(context: Context) {
        val p = context.getSharedPreferences("history", Context.MODE_PRIVATE)
        prefs = p
        _scanHistory.value = try {
            val arr = JSONArray(p.getString("items", "[]"))
            (0 until arr.length()).map { fromJson(arr.getJSONObject(it)) }
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun recordLink(report: UrlAnalysisReport) {
        ProtectionStats.onScanned(isThreat(report.threatLevel))
        addScan(
            ScanResult(
                id = UUID.randomUUID().toString(),
                category = ThreatCategory.PHISHING_URL,
                threatLevel = report.threatLevel,
                title = report.canonicalDomain.ifBlank { "Link" },
                summary = report.finalVerdict,
                riskScore = report.riskScore,
                indicators = emptyList(),
                recommendation = "",
                rawTarget = report.originalUrl.substringBefore('?').take(300)
            )
        )
    }

    fun recordMessage(report: MessageAnalysisReport, source: String? = null) {
        ProtectionStats.onScanned(isThreat(report.threatLevel))
        val kind = report.detectedScamTypes.firstOrNull() ?: "Message"
        addScan(
            ScanResult(
                id = UUID.randomUUID().toString(),
                category = ThreatCategory.SCAM_MESSAGE,
                threatLevel = report.threatLevel,
                title = if (source.isNullOrBlank()) kind else "$kind • $source",
                summary = report.finalVerdict,
                riskScore = report.riskScore,
                indicators = emptyList(),
                recommendation = "",
                rawTarget = SecurityUtils.sanitizeSensitiveData(report.rawText).take(300)
            )
        )
    }

    fun recordApp(report: ApkSecurityReport) {
        ProtectionStats.onScanned(true)
        addScan(
            ScanResult(
                id = UUID.randomUUID().toString(),
                category = ThreatCategory.MALICIOUS_APK,
                threatLevel = report.threatLevel,
                title = "App • ${report.appName}",
                summary = report.indicators.filter { it.level.severityOrder >= 3 }.joinToString(", ") { it.title },
                riskScore = report.riskScore,
                indicators = emptyList(),
                recommendation = "",
                rawTarget = report.packageName
            )
        )
    }

    private fun isThreat(level: ThreatLevel) = level == ThreatLevel.CRITICAL || level == ThreatLevel.HIGH

    @Synchronized
    private fun addScan(result: ScanResult) {
        _scanHistory.value = (listOf(result) + _scanHistory.value).take(MAX_ITEMS)
        save()
    }

    @Synchronized
    fun clearHistory() {
        _scanHistory.value = emptyList()
        save()
    }

    private fun save() {
        val arr = JSONArray()
        _scanHistory.value.forEach { arr.put(toJson(it)) }
        prefs?.edit()?.putString("items", arr.toString())?.apply()
    }

    private fun toJson(s: ScanResult) = JSONObject()
        .put("id", s.id).put("cat", s.category.name).put("level", s.threatLevel.name)
        .put("title", s.title).put("summary", s.summary).put("score", s.riskScore)
        .put("time", s.timestamp).put("target", s.rawTarget)

    private fun fromJson(o: JSONObject) = ScanResult(
        id = o.getString("id"),
        category = ThreatCategory.valueOf(o.getString("cat")),
        threatLevel = ThreatLevel.valueOf(o.getString("level")),
        title = o.getString("title"),
        summary = o.getString("summary"),
        riskScore = o.getInt("score"),
        indicators = emptyList(),
        recommendation = "",
        timestamp = o.getLong("time"),
        rawTarget = o.getString("target")
    )
}
