package org.nexus.shield.ui.screens.link

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.core.model.UrlAnalysisReport
import org.nexus.shield.core.util.SecurityUtils
import org.nexus.shield.core.Protection
import org.nexus.shield.data.repository.ThreatHistoryRepository
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalFocusManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.nexus.shield.ui.components.CyberCard
import org.nexus.shield.ui.components.ThreatBadge
import org.nexus.shield.ui.components.ThreatIndicatorCard
import org.nexus.shield.ui.components.ThreatScoreBar
import org.nexus.shield.ui.theme.*

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LinkScannerScreen(
    initialUrl: String? = null,
    onBack: () -> Unit
) {
    val scrollState = rememberScrollState()
    val scope = rememberCoroutineScope()
    val focus = LocalFocusManager.current

    var urlInput by rememberSaveable { mutableStateOf(initialUrl ?: "") }
    var scanResult by remember { mutableStateOf<UrlAnalysisReport?>(null) }
    var isChecking by remember { mutableStateOf(false) }
    var sharedHandled by rememberSaveable { mutableStateOf(false) }

    fun scan(text: String, save: Boolean) {
        focus.clearFocus()
        scope.launch {
            // If a whole message was pasted, check the link inside it
            val link = SecurityUtils.extractUrls(text).firstOrNull() ?: text.trim()
            isChecking = true
            val report = withContext(Dispatchers.IO) { Protection.liveLinks.check(link) }
            isChecking = false
            scanResult = report
            if (save) ThreatHistoryRepository.recordLink(report)
        }
    }

    LaunchedEffect(initialUrl) {
        if (!initialUrl.isNullOrBlank()) {
            urlInput = initialUrl
            scan(initialUrl, save = !sharedHandled)
            sharedHandled = true
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(CyberBackground)
            .padding(16.dp)
            .verticalScroll(scrollState)
    ) {
        // Screen Header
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
            Column {
                Text(
                    text = "LINK SCANNER",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "Live check with Quad9 and Cloudflare",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Input Card
        CyberCard {
            Text(
                text = "TARGET URL / LINK",
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextSecondary,
                fontFamily = FontFamily.Monospace
            )
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("Paste suspicious URL (e.g. from WhatsApp/SMS)", color = TextMuted) },
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = CyberCyan,
                    unfocusedBorderColor = CyberBorder,
                    focusedTextColor = TextPrimary,
                    unfocusedTextColor = TextPrimary,
                    cursorColor = CyberCyan
                ),
                maxLines = 3,
                trailingIcon = {
                    if (urlInput.isNotEmpty()) {
                        IconButton(onClick = { urlInput = ""; scanResult = null }) {
                            Icon(Icons.Default.Clear, contentDescription = "Clear", tint = TextMuted)
                        }
                    }
                }
            )

            Spacer(modifier = Modifier.height(12.dp))

            Button(
                onClick = {
                    if (urlInput.isNotBlank()) {
                        scan(urlInput, save = true)
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CyberCyan),
                shape = RoundedCornerShape(10.dp),
                enabled = urlInput.isNotBlank() && !isChecking
            ) {
                Icon(Icons.Default.Search, contentDescription = null, tint = CyberBackground)
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = if (isChecking) "CHECKING…" else "CHECK LINK",
                    color = CyberBackground,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Quick Test Phishing Presets
        Text(
            text = "TRY AN EXAMPLE",
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            color = TextSecondary,
            fontFamily = FontFamily.Monospace
        )
        Spacer(modifier = Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = {
                    urlInput = "https://sbi-yono-kyc-update.xyz/login"
                    scan(urlInput, save = false)
                },
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = ThreatCritical)
            ) {
                Text("Fake SBI", fontSize = 11.sp)
            }
            OutlinedButton(
                onClick = {
                    urlInput = "http://185.220.101.5/yono/update-pan.html"
                    scan(urlInput, save = false)
                },
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = ThreatHigh)
            ) {
                Text("IP link", fontSize = 11.sp)
            }
            OutlinedButton(
                onClick = {
                    urlInput = "https://onlinesbi.sbi"
                    scan(urlInput, save = false)
                },
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = ThreatSafe)
            ) {
                Text("Real SBI", fontSize = 11.sp)
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Scan Results
        scanResult?.let { result ->
            Text(
                text = "RESULT",
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                color = TextSecondary,
                fontFamily = FontFamily.Monospace
            )
            Spacer(modifier = Modifier.height(10.dp))

            CyberCard(
                borderColor = when (result.threatLevel) {
                    ThreatLevel.CRITICAL -> ThreatCritical
                    ThreatLevel.HIGH -> ThreatHigh
                    ThreatLevel.WARNING -> ThreatWarning
                    ThreatLevel.UNKNOWN -> ThreatUnknown
                    else -> ThreatSafe
                }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = result.canonicalDomain,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            color = TextPrimary,
                            fontFamily = FontFamily.Monospace
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = if (result.isIpHost) "Bare IP address" else "Domain Name",
                            fontSize = 11.sp,
                            color = TextSecondary
                        )
                    }
                    ThreatBadge(level = result.threatLevel)
                }

                Spacer(modifier = Modifier.height(14.dp))
                ThreatScoreBar(score = result.riskScore)

                Spacer(modifier = Modifier.height(14.dp))
                HorizontalDivider(color = CyberBorder)
                Spacer(modifier = Modifier.height(10.dp))

                Text(
                    text = result.finalVerdict,
                    fontSize = 13.sp,
                    color = when (result.threatLevel) {
                        ThreatLevel.CRITICAL -> ThreatCritical
                        ThreatLevel.HIGH -> ThreatHigh
                        ThreatLevel.WARNING -> ThreatWarning
                        ThreatLevel.UNKNOWN -> TextSecondary
                        else -> ThreatSafe
                    },
                    fontWeight = FontWeight.SemiBold
                )
            }

            Spacer(modifier = Modifier.height(16.dp))

            if (result.indicators.isNotEmpty()) {
                Text(
                    text = "WHY (${result.indicators.size})",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextSecondary,
                    fontFamily = FontFamily.Monospace
                )
                Spacer(modifier = Modifier.height(8.dp))

                result.indicators.forEach { indicator ->
                    ThreatIndicatorCard(indicator = indicator)
                    Spacer(modifier = Modifier.height(8.dp))
                }
            }
        }
    }
}
