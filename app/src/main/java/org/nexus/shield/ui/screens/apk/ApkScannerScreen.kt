package org.nexus.shield.ui.screens.apk

import android.content.Intent
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.nexus.shield.core.model.ApkSecurityReport
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.domain.engine.apk.ApkSecurityAnalyzer
import org.nexus.shield.ui.components.CyberCard
import org.nexus.shield.ui.components.open
import org.nexus.shield.ui.components.ThreatBadge
import org.nexus.shield.ui.components.ThreatIndicatorCard
import org.nexus.shield.ui.components.ThreatScoreBar
import org.nexus.shield.ui.theme.*

@Composable
fun ApkScannerScreen(
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val analyzer = remember { ApkSecurityAnalyzer(context.applicationContext) }
    val scope = rememberCoroutineScope()

    var isScanning by remember { mutableStateOf(true) }
    var appReports by remember { mutableStateOf<List<ApkSecurityReport>>(emptyList()) }
    var selectedPackage by remember { mutableStateOf<String?>(null) }
    var filterRiskyOnly by remember { mutableStateOf(false) }
    var fileReport by remember { mutableStateOf<ApkSecurityReport?>(null) }

    fun runScan() {
        isScanning = true
        scope.launch {
            appReports = withContext(Dispatchers.IO) { analyzer.scanInstalledApps() }
            isScanning = false
        }
    }

    val pickApk = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            val report = withContext(Dispatchers.IO) { analyzer.scanApkFile(uri) }
            if (report == null) Toast.makeText(context, "This is not a readable APK file", Toast.LENGTH_LONG).show()
            fileReport = report
        }
    }

    LaunchedEffect(Unit) {
        runScan()
    }

    val displayedApps = if (filterRiskyOnly) {
        appReports.filter { it.threatLevel != ThreatLevel.SAFE }
    } else appReports.filter { !it.isSystemApp }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(CyberBackground)
            .padding(16.dp)
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(onClick = onBack) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = "Back",
                    tint = CyberCyan
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "APP & APK SCANNER",
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "Finds apps that could steal your OTPs",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
            IconButton(onClick = { runScan() }) {
                Icon(Icons.Default.Refresh, contentDescription = "Rescan", tint = CyberCyan)
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Summary Card
        CyberCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        text = "APPS CHECKED",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TextSecondary,
                        fontFamily = FontFamily.Monospace
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "${appReports.size}",
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold,
                        color = CyberCyan
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    val riskyCount = appReports.count { it.threatLevel in listOf(ThreatLevel.CRITICAL, ThreatLevel.HIGH) }
                    Box(
                        modifier = Modifier
                            .background(
                                if (riskyCount > 0) ThreatCritical.copy(alpha = 0.2f) else ThreatSafe.copy(alpha = 0.2f),
                                RoundedCornerShape(8.dp)
                            )
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = if (riskyCount > 0) "$riskyCount RISKY" else "NONE RISKY",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            color = if (riskyCount > 0) ThreatCritical else ThreatSafe,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Show risky apps only",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
                Switch(
                    checked = filterRiskyOnly,
                    onCheckedChange = { filterRiskyOnly = it },
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = CyberCyan,
                        checkedTrackColor = CyberSurfaceVariant
                    )
                )
            }
            Button(
                onClick = { pickApk.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) },
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = CyberCyan),
                shape = RoundedCornerShape(8.dp)
            ) {
                Icon(Icons.Default.FileOpen, contentDescription = null, tint = CyberBackground)
                Spacer(modifier = Modifier.width(8.dp))
                Text("Check an APK file", color = CyberBackground, fontWeight = FontWeight.Bold)
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        if (isScanning) {
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    CircularProgressIndicator(color = CyberCyan)
                    Spacer(modifier = Modifier.height(12.dp))
                    Text("Checking your apps…", color = TextSecondary)
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(displayedApps, key = { it.packageName }) { app ->
                    AppReportItem(
                        report = app,
                        isSelected = selectedPackage == app.packageName,
                        fingerprint = analyzer::fingerprint,
                        onClick = {
                            selectedPackage = if (selectedPackage == app.packageName) null else app.packageName
                        },
                        onOpenSettings = {
                            context.open(
                                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                                    .setData(Uri.fromParts("package", app.packageName, null))
                            )
                        }
                    )
                }
            }
        }
    }

    fileReport?.let { report ->
        AlertDialog(
            onDismissRequest = { fileReport = null },
            confirmButton = { TextButton(onClick = { fileReport = null }) { Text("Close") } },
            title = { Text(report.appName) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    ThreatBadge(level = report.threatLevel)
                    Text("${report.packageName} • v${report.versionName}", fontSize = 12.sp, color = TextSecondary)
                    ThreatScoreBar(score = report.riskScore)
                    report.indicators.forEach { ThreatIndicatorCard(indicator = it) }
                    Text(
                        "This checks what the app can do, not its code. Install only if you trust who sent it.",
                        fontSize = 12.sp, color = TextSecondary
                    )
                }
            },
            containerColor = CyberSurface
        )
    }
}

@Composable
private fun AppReportItem(
    report: ApkSecurityReport,
    isSelected: Boolean,
    fingerprint: (String) -> String,
    onClick: () -> Unit,
    onOpenSettings: () -> Unit
) {
    CyberCard(
        borderColor = when (report.threatLevel) {
            ThreatLevel.CRITICAL -> ThreatCritical
            ThreatLevel.HIGH -> ThreatHigh
            ThreatLevel.WARNING -> ThreatWarning
            else -> CyberBorder
        }
    ) {
        Column(modifier = Modifier.clickable { onClick() }) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = report.appName,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        color = TextPrimary
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = report.packageName,
                        fontSize = 11.sp,
                        color = TextSecondary,
                        fontFamily = FontFamily.Monospace
                    )
                }
                ThreatBadge(level = report.threatLevel)
            }

            Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = if (report.isSideloaded) "Not from an app store" else if (report.isSystemApp) "Came with the phone" else "From an app store",
                    fontSize = 11.sp,
                    color = if (report.isSideloaded) ThreatWarning else ThreatSafe
                )
                Text(
                    text = "v${report.versionName}",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = TextMuted
                )
            }

            if (isSelected) {
                Spacer(modifier = Modifier.height(14.dp))
                HorizontalDivider(color = CyberBorder)
                Spacer(modifier = Modifier.height(10.dp))

                ThreatScoreBar(score = report.riskScore)
                val hash by produceState("…", report.packageName) {
                    value = withContext(Dispatchers.IO) { fingerprint(report.packageName) }
                }

                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "SHA-256 FINGERPRINT:",
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextSecondary,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = hash,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    color = CyberCyan
                )

                if (report.indicators.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = "WHY (${report.indicators.size})",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        color = TextSecondary,
                        fontFamily = FontFamily.Monospace
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    report.indicators.forEach { ind ->
                        ThreatIndicatorCard(indicator = ind)
                        Spacer(modifier = Modifier.height(6.dp))
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))
                Button(
                    onClick = onOpenSettings,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = CyberSurfaceVariant),
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Icon(Icons.Default.Settings, contentDescription = null, tint = CyberCyan)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Permissions / Uninstall",
                        fontSize = 11.sp,
                        color = TextPrimary,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }
    }
}
