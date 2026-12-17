package org.nexus.shield.ui.screens.dashboard

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Chat
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.foundation.clickable
import androidx.compose.ui.platform.LocalContext
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.NotificationManagerCompat
import androidx.lifecycle.compose.LifecycleResumeEffect
import android.Manifest
import android.content.Intent
import android.os.Build
import android.provider.Settings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.nexus.shield.data.repository.ProtectionStats
import org.nexus.shield.domain.engine.apk.ApkSecurityAnalyzer
import org.nexus.shield.service.vpn.NexusDnsVpnService
import org.nexus.shield.ui.components.open
import org.nexus.shield.ui.components.CyberCard
import org.nexus.shield.ui.components.CyberMetricCard
import org.nexus.shield.ui.theme.*

@Composable
fun DashboardScreen(
    onNavigateToLinkScan: () -> Unit,
    onNavigateToMessageScan: () -> Unit,
    onNavigateToApkScan: () -> Unit,
    onNavigateToFirewall: () -> Unit,
    onNavigateToPrivacy: () -> Unit,
    onNavigateToHistory: () -> Unit,
    onNavigateToSettings: () -> Unit,
    onNavigateToEmergency: () -> Unit
) {
    val scrollState = rememberScrollState()
    val context = LocalContext.current
    val firewallOn by NexusDnsVpnService.isVpnRunning.collectAsState()
    val stats by ProtectionStats.stats.collectAsState()
    var listenerOn by remember { mutableStateOf(false) }
    var notificationsOn by remember { mutableStateOf(false) }
    var riskyApps by rememberSaveable { mutableStateOf<Int?>(null) }
    var askedOnce by rememberSaveable { mutableStateOf(false) }

    fun refresh() {
        val manager = NotificationManagerCompat.from(context)
        listenerOn = context.packageName in NotificationManagerCompat.getEnabledListenerPackages(context)
        notificationsOn = manager.areNotificationsEnabled()
    }
    val askNotifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { refresh() }

    // Settings may have changed while the user was away from the app
    LifecycleResumeEffect(Unit) {
        refresh()
        onPauseOrDispose { }
    }
    LaunchedEffect(Unit) {
        riskyApps = withContext(Dispatchers.IO) { ApkSecurityAnalyzer(context).riskyAppCount() }
    }
    val allOn = firewallOn && listenerOn && notificationsOn
    val statusColor = if (allOn) ThreatSafe else ThreatWarning

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(CyberBackground)
            .verticalScroll(scrollState)
            .padding(16.dp)
    ) {
        // App Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "NEXUS SHIELD AI",
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Black,
                    color = CyberCyan,
                    letterSpacing = 1.2.sp,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "Protection that stays on your phone",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                IconButton(onClick = onNavigateToHistory) {
                    Icon(Icons.Default.History, contentDescription = "History", tint = CyberCyan)
                }
                IconButton(onClick = onNavigateToSettings) {
                    Icon(Icons.Default.Settings, contentDescription = "Settings", tint = TextSecondary)
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Main Status Card
        CyberCard(
            borderColor = statusColor.copy(alpha = 0.5f),
            backgroundColor = CyberSurface
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(52.dp)
                        .clip(CircleShape)
                        .background(CyberCyan.copy(alpha = 0.15f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Default.Shield,
                        contentDescription = null,
                        tint = statusColor,
                        modifier = Modifier.size(30.dp)
                    )
                }
                Spacer(modifier = Modifier.width(16.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (allOn) "PROTECTION ON" else "SETUP NEEDED",
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                        color = TextPrimary,
                        fontFamily = FontFamily.Monospace
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = if (allOn) "Firewall and message alerts are running" else "Tap below to turn on",
                        fontSize = 12.sp,
                        color = statusColor
                    )
                }
            }

            Spacer(modifier = Modifier.height(14.dp))
            HorizontalDivider(color = CyberBorder)
            StatusRow("Firewall: fake sites and ads", firewallOn, onNavigateToFirewall)
            StatusRow("WhatsApp / SMS fraud alerts", listenerOn, onNavigateToPrivacy)
            StatusRow("Warnings allowed to show", notificationsOn) {
                if (Build.VERSION.SDK_INT >= 33 && !askedOnce) {
                    askedOnce = true
                    askNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    context.open(
                        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                            .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        Row(
            modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            CyberMetricCard(
                title = "Threats found",
                value = "${stats.threatsFound}",
                subtitle = "Links and messages",
                icon = Icons.Default.LinkOff,
                accentColor = ThreatCritical,
                modifier = Modifier.weight(1f).fillMaxHeight()
            )
            CyberMetricCard(
                title = "Scanned",
                value = "${stats.itemsScanned}",
                subtitle = "Links and messages",
                icon = Icons.Default.Sms,
                accentColor = CyberCyan,
                modifier = Modifier.weight(1f).fillMaxHeight()
            )
        }

        Spacer(modifier = Modifier.height(12.dp))

        Row(
            modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            CyberMetricCard(
                title = "Sites blocked",
                value = "${stats.domainsBlocked}",
                subtitle = "By the firewall",
                icon = Icons.Default.Security,
                accentColor = ThreatSafe,
                modifier = Modifier.weight(1f).fillMaxHeight()
            )
            CyberMetricCard(
                title = "Risky apps",
                value = riskyApps?.toString() ?: "…",
                subtitle = "On this phone",
                icon = Icons.Default.PrivacyTip,
                accentColor = ThreatWarning,
                modifier = Modifier.weight(1f).fillMaxHeight()
            )
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Security Modules Action Center
        Text(
            text = "TOOLS",
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = TextSecondary,
            fontFamily = FontFamily.Monospace,
            letterSpacing = 1.sp
        )
        Spacer(modifier = Modifier.height(10.dp))

        ModuleActionRow(
            title = "Link Scanner",
            subtitle = "Check a link before you open it",
            icon = Icons.Default.Link,
            onClick = onNavigateToLinkScan
        )
        Spacer(modifier = Modifier.height(10.dp))

        ModuleActionRow(
            title = "Message Scanner",
            subtitle = "Fake KYC, electricity bill, UPI and job scams",
            icon = Icons.AutoMirrored.Filled.Chat,
            onClick = onNavigateToMessageScan
        )
        Spacer(modifier = Modifier.height(10.dp))

        ModuleActionRow(
            title = "App & APK Scanner",
            subtitle = "Check installed apps, or an APK file before installing",
            icon = Icons.Default.Android,
            onClick = onNavigateToApkScan
        )
        Spacer(modifier = Modifier.height(10.dp))

        ModuleActionRow(
            title = "Firewall",
            subtitle = "Block fake sites and ads in every app",
            icon = Icons.Default.VpnLock,
            onClick = onNavigateToFirewall
        )
        Spacer(modifier = Modifier.height(10.dp))

        ModuleActionRow(
            title = "Privacy Check",
            subtitle = "See which apps can use your camera, mic and SMS",
            icon = Icons.Default.Visibility,
            onClick = onNavigateToPrivacy
        )

        Spacer(modifier = Modifier.height(24.dp))

        // Emergency Assistance Action
        Button(
            onClick = onNavigateToEmergency,
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            colors = ButtonDefaults.buttonColors(containerColor = ThreatCritical),
            shape = RoundedCornerShape(12.dp)
        ) {
            Icon(imageVector = Icons.Default.Warning, contentDescription = null, tint = Color.White)
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = "FRAUD? CALL 1930",
                color = Color.White,
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp,
                fontFamily = FontFamily.Monospace
            )
        }
        Spacer(modifier = Modifier.height(16.dp))
    }
}

@Composable
private fun ModuleActionRow(
    title: String,
    subtitle: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    onClick: () -> Unit
) {
    CyberCard(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).clickable(onClick = onClick),
        borderColor = CyberBorder
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(CyberSurfaceVariant),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = CyberCyan,
                    modifier = Modifier.size(22.dp)
                )
            }
            Spacer(modifier = Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
            Icon(
                imageVector = Icons.Default.ChevronRight,
                contentDescription = null,
                tint = CyberCyan
            )
        }
    }
}

@Composable
private fun StatusRow(label: String, isOn: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .heightIn(min = 48.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = if (isOn) Icons.Default.CheckCircle else Icons.Default.ErrorOutline,
            contentDescription = null,
            tint = if (isOn) ThreatSafe else ThreatWarning,
            modifier = Modifier.size(20.dp)
        )
        Spacer(modifier = Modifier.width(10.dp))
        Text(text = label, fontSize = 13.sp, color = TextPrimary, modifier = Modifier.weight(1f))
        Text(
            text = if (isOn) "ON" else "TURN ON",
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = if (isOn) ThreatSafe else ThreatWarning
        )
    }
}
