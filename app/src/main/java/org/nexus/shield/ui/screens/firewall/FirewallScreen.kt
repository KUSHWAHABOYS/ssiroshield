package org.nexus.shield.ui.screens.firewall

import android.app.Activity
import android.widget.Toast
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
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
import org.nexus.shield.core.model.FirewallLogEntry
import org.nexus.shield.domain.engine.firewall.FirewallFailMode
import org.nexus.shield.domain.engine.firewall.FirewallRepository
import org.nexus.shield.service.vpn.NexusDnsVpnService
import org.nexus.shield.ui.components.CyberCard
import org.nexus.shield.ui.theme.*

@Composable
fun FirewallScreen(
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val isVpnRunning by NexusDnsVpnService.isVpnRunning.collectAsState()
    val logs by FirewallRepository.logs.collectAsState()
    val blocklist by FirewallRepository.blocklist.collectAsState()
    val allowlist by FirewallRepository.allowlist.collectAsState()

    var domainToBlockInput by remember { mutableStateOf("") }
    var selectedFailMode by remember { mutableStateOf(FirewallRepository.failMode) }

    val vpnLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) NexusDnsVpnService.start(context)
    }

    fun toggleVpn() {
        if (isVpnRunning) {
            NexusDnsVpnService.stop(context)
            return
        }
        try {
            val consent = VpnService.prepare(context)
            if (consent != null) vpnLauncher.launch(consent) else NexusDnsVpnService.start(context)
        } catch (e: Exception) {
            Toast.makeText(context, "This phone does not allow a VPN firewall", Toast.LENGTH_LONG).show()
        }
    }

    fun addRule(block: Boolean) {
        val added = if (block) FirewallRepository.addUserBlock(domainToBlockInput)
        else FirewallRepository.addUserAllow(domainToBlockInput)
        if (added) domainToBlockInput = ""
        else Toast.makeText(context, "Write a site name like example.com", Toast.LENGTH_SHORT).show()
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(CyberBackground),
        contentPadding = PaddingValues(16.dp)
    ) {
        item {
            Column {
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
                    text = "PHISHING FIREWALL",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "Blocks known fake sites in every app",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Master Switch Card
        CyberCard(
            borderColor = if (isVpnRunning) ThreatSafe else CyberBorder
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (isVpnRunning) "FIREWALL ON" else "FIREWALL OFF",
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                        color = if (isVpnRunning) ThreatSafe else TextSecondary,
                        fontFamily = FontFamily.Monospace
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = if (isVpnRunning) "DNS server: ${FirewallRepository.upstreamDnsServer}" else "Turn on the switch and allow the VPN request",
                        fontSize = 12.sp,
                        color = TextMuted
                    )
                }
                Switch(
                    checked = isVpnRunning,
                    onCheckedChange = { toggleVpn() },
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = CyberBackground,
                        checkedTrackColor = ThreatSafe,
                        uncheckedThumbColor = TextMuted,
                        uncheckedTrackColor = CyberSurfaceVariant
                    )
                )
            }

            Spacer(modifier = Modifier.height(10.dp))
            HorizontalDivider(color = CyberBorder)
            Spacer(modifier = Modifier.height(10.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "If DNS server fails:",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = selectedFailMode == FirewallFailMode.FAIL_OPEN,
                        onClick = {
                            selectedFailMode = FirewallFailMode.FAIL_OPEN
                            FirewallRepository.failMode = FirewallFailMode.FAIL_OPEN
                        },
                        colors = chipColors(),
                        label = { Text("Use backup", fontSize = 11.sp) }
                    )
                    FilterChip(
                        selected = selectedFailMode == FirewallFailMode.FAIL_CLOSED,
                        onClick = {
                            selectedFailMode = FirewallFailMode.FAIL_CLOSED
                            FirewallRepository.failMode = FirewallFailMode.FAIL_CLOSED
                        },
                        colors = chipColors(),
                        label = { Text("Stop", fontSize = 11.sp) }
                    )
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Works with Private DNS set to Off or Automatic. Only one VPN can run at a time.",
                fontSize = 11.sp,
                color = TextSecondary
            )
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Custom Domain Block Entry
        CyberCard {
            Text(
                text = "BLOCK OR ALLOW A SITE",
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextSecondary,
                fontFamily = FontFamily.Monospace
            )
            Spacer(modifier = Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = domainToBlockInput,
                    onValueChange = { domainToBlockInput = it },
                    modifier = Modifier.weight(1f),
                    placeholder = { Text("example.com", fontSize = 12.sp, color = TextMuted) },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = CyberCyan,
                        unfocusedBorderColor = CyberBorder,
                        focusedTextColor = TextPrimary,
                        unfocusedTextColor = TextPrimary
                    )
                )
                IconButton(onClick = { addRule(block = true) }) {
                    Icon(Icons.Default.Block, contentDescription = "Block this site", tint = ThreatCritical)
                }
                IconButton(onClick = { addRule(block = false) }) {
                    Icon(Icons.Default.CheckCircle, contentDescription = "Always allow this site", tint = ThreatSafe)
                }
            }
        }

            }
        }

        items(blocklist.sorted(), key = { "b$it" }) { domain ->
            RuleRow(domain, isBlock = true) { FirewallRepository.removeUserBlock(domain) }
        }
        items(allowlist.sorted(), key = { "a$it" }) { domain ->
            RuleRow(domain, isBlock = false) { FirewallRepository.removeUserAllow(domain) }
        }

        item {
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                text = "RECENT LOOKUPS",
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                color = TextSecondary,
                fontFamily = FontFamily.Monospace
            )
            Spacer(modifier = Modifier.height(8.dp))
            if (logs.isEmpty()) {
                Text(
                    text = "Sites your apps contact will appear here while the firewall is on.",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
        }
        items(logs, key = { it.id }) { entry ->
            LogItemCard(entry = entry)
            Spacer(modifier = Modifier.height(6.dp))
        }
    }
}

@Composable
private fun RuleRow(domain: String, isBlock: Boolean, onRemove: () -> Unit) {
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Icon(
            imageVector = if (isBlock) Icons.Default.Block else Icons.Default.CheckCircle,
            contentDescription = if (isBlock) "Blocked" else "Allowed",
            tint = if (isBlock) ThreatCritical else ThreatSafe,
            modifier = Modifier.size(18.dp)
        )
        Spacer(modifier = Modifier.width(10.dp))
        Text(text = domain, fontSize = 13.sp, color = TextPrimary, modifier = Modifier.weight(1f))
        IconButton(onClick = onRemove) {
            Icon(Icons.Default.Close, contentDescription = "Remove rule for $domain", tint = TextSecondary)
        }
    }
}

@Composable
private fun LogItemCard(entry: FirewallLogEntry) {
    CyberCard(
        borderColor = if (entry.isBlocked) ThreatCritical.copy(alpha = 0.5f) else CyberBorder
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = entry.queriedDomain,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = entry.reason,
                    fontSize = 11.sp,
                    color = if (entry.isBlocked) ThreatCritical else ThreatSafe
                )
            }
            Box(
                modifier = Modifier
                    .background(
                        if (entry.isBlocked) ThreatCritical.copy(alpha = 0.2f) else ThreatSafe.copy(alpha = 0.2f),
                        RoundedCornerShape(6.dp)
                    )
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Text(
                    text = if (entry.isBlocked) "BLOCKED" else "ALLOWED",
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (entry.isBlocked) ThreatCritical else ThreatSafe,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun chipColors() = FilterChipDefaults.filterChipColors(
    labelColor = TextSecondary,
    selectedContainerColor = CyberCyan.copy(alpha = 0.2f),
    selectedLabelColor = CyberCyan
)
