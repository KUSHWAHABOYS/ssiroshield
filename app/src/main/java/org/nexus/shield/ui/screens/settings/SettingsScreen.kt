package org.nexus.shield.ui.screens.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
import org.nexus.shield.core.Protection
import org.nexus.shield.data.threat.FeedStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import org.nexus.shield.domain.engine.firewall.FirewallRepository
import org.nexus.shield.ui.components.CyberCard
import org.nexus.shield.ui.theme.*

@Composable
fun SettingsScreen(
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val scrollState = rememberScrollState()
    val scope = rememberCoroutineScope()
    val dateFormat = remember { SimpleDateFormat("dd MMM yyyy", Locale.getDefault()) }
    val version = remember { context.packageManager.getPackageInfo(context.packageName, 0).versionName }
    var status by remember { mutableStateOf<FeedStatus?>(null) }
    var malwareCount by remember { mutableStateOf<Int?>(null) }
    var aiReady by remember { mutableStateOf<Boolean?>(null) }
    var isUpdating by remember { mutableStateOf(false) }
    var updateMessage by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            status = Protection.threats.getFeedStatus()
            malwareCount = Protection.malware.size
            aiReady = Protection.ai.isReady
        }
    }
    var selectedDns by remember { mutableStateOf(FirewallRepository.upstreamDnsServer) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(CyberBackground)
            .padding(16.dp)
            .verticalScroll(scrollState)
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
            Column {
                Text(
                    text = "SETTINGS",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "Threat lists and DNS server",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Threat Intel Feed Card
        CyberCard {
            Text(
                text = "THREAT LISTS",
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextSecondary,
                fontFamily = FontFamily.Monospace
            )
            Spacer(modifier = Modifier.height(8.dp))
            InfoRow("Phishing sites in list", status?.let { "%,d".format(it.domainCount) } ?: "…")
            InfoRow("Ad and tracker sites", status?.let { "%,d".format(it.adCount) } ?: "…")
            InfoRow("Malware and spyware records", malwareCount?.let { "%,d".format(it) } ?: "…")
            InfoRow("List date", status?.let { dateFormat.format(Date(it.updatedAt)) } ?: "…", status?.isStale == true)
            InfoRow("AI model", when (aiReady) { true -> "Working"; false -> "Not available"; null -> "…" }, aiReady == false)

            Spacer(modifier = Modifier.height(10.dp))
            Button(
                onClick = {
                    isUpdating = true
                    updateMessage = null
                    scope.launch {
                        val result = withContext(Dispatchers.IO) { runCatching { Protection.malware.update(); Protection.threats.update() } }
                        result.onSuccess { status = it; malwareCount = Protection.malware.size; updateMessage = "Updated" }
                            .onFailure { updateMessage = "Could not update. Check your internet. The old list is still in use." }
                        isUpdating = false
                    }
                },
                enabled = !isUpdating,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = CyberSurfaceVariant),
                shape = RoundedCornerShape(8.dp)
            ) {
                Icon(Icons.Default.Sync, contentDescription = null, tint = CyberCyan)
                Spacer(modifier = Modifier.width(8.dp))
                Text(if (isUpdating) "Updating…" else "Update lists (14 MB)", fontSize = 13.sp, color = TextPrimary)
            }
            updateMessage?.let { Text(it, fontSize = 12.sp, color = TextSecondary) }
            Spacer(modifier = Modifier.height(6.dp))
            Text("Sources: Phishing.Database (MIT), StevenBlack hosts (MIT), CrUX top list (CC-BY-SA 4.0), ESET malware-ioc (BSD), Echap stalkerware-indicators (CC-BY 4.0). Refreshed weekly on Wi-Fi.", fontSize = 11.sp, color = TextSecondary)
        }

        Spacer(modifier = Modifier.height(14.dp))

        // DNS Upstream Selector
        CyberCard {
            Text(
                text = "FIREWALL DNS SERVER",
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextSecondary,
                fontFamily = FontFamily.Monospace
            )
            Spacer(modifier = Modifier.height(8.dp))

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Quad9 (9.9.9.9)", fontSize = 13.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
                        Text("Blocks harmful sites too", fontSize = 11.sp, color = TextMuted)
                    }
                    RadioButton(
                        selected = selectedDns == "9.9.9.9",
                        onClick = {
                            selectedDns = "9.9.9.9"
                            FirewallRepository.upstreamDnsServer = "9.9.9.9"
                        },
                        colors = RadioButtonDefaults.colors(selectedColor = CyberCyan)
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Cloudflare Security (1.1.1.2)", fontSize = 13.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
                        Text("Recommended. Blocked the most fake sites in our test", fontSize = 11.sp, color = TextMuted)
                    }
                    RadioButton(
                        selected = selectedDns == "1.1.1.2",
                        onClick = {
                            selectedDns = "1.1.1.2"
                            FirewallRepository.upstreamDnsServer = "1.1.1.2"
                        },
                        colors = RadioButtonDefaults.colors(selectedColor = CyberCyan)
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Honest Limitations Statement
        CyberCard(
            borderColor = CyberBorder
        ) {
            Text(
                text = "WHAT THIS APP CANNOT DO",
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextSecondary,
                fontFamily = FontFamily.Monospace
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "• No app can catch every fraud. If money is involved, check with your bank first.\n" +
                        "• No app can detect all malware. New malware may not be on any list yet, so keep Google Play Protect on and do not install APK files sent in messages.\n" +
                        "• Message text is checked on this phone and never uploaded. For links, only the site name is sent to Quad9 and Cloudflare.\n" +
                        "• It cannot delete or block a message inside WhatsApp.",
                fontSize = 11.sp,
                color = TextMuted,
                lineHeight = 17.sp
            )
        }

        Spacer(modifier = Modifier.height(20.dp))

        // App Version
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = "NEXUS SHIELD AI v$version",
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
                color = CyberCyan,
                fontFamily = FontFamily.Monospace
            )
        }
        Spacer(modifier = Modifier.height(16.dp))
    }
}

@Composable
private fun InfoRow(label: String, value: String, isWarning: Boolean = false) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, fontSize = 12.sp, color = TextSecondary)
        Text(value, fontSize = 12.sp, color = if (isWarning) ThreatWarning else TextPrimary)
    }
}
