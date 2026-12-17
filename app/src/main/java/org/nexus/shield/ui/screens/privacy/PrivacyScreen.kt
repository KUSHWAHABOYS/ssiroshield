package org.nexus.shield.ui.screens.privacy

import android.content.Intent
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
import org.nexus.shield.core.model.PrivacyAuditItem
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.domain.engine.privacy.PrivacyGuardAnalyzer
import org.nexus.shield.service.notification.NotificationScamListener
import org.nexus.shield.ui.components.CyberCard
import org.nexus.shield.ui.components.open
import androidx.core.app.NotificationManagerCompat
import androidx.lifecycle.compose.LifecycleResumeEffect
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import android.net.Uri
import android.os.Build
import org.nexus.shield.ui.theme.*

@Composable
fun PrivacyScreen(
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val analyzer = remember { PrivacyGuardAnalyzer(context) }
    var auditItems by remember { mutableStateOf<List<PrivacyAuditItem>>(emptyList()) }
    var listenerOn by remember { mutableStateOf(false) }
    LifecycleResumeEffect(Unit) {
        listenerOn = context.packageName in NotificationManagerCompat.getEnabledListenerPackages(context)
        onPauseOrDispose { }
    }
    var expandedItem by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        auditItems = withContext(Dispatchers.IO) { analyzer.performPrivacyAudit() }
    }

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
                    text = "PRIVACY CHECK",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "What your apps are allowed to use",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        CyberCard(borderColor = if (listenerOn) ThreatSafe else ThreatWarning) {
            Text(
                text = if (listenerOn) "Message fraud alerts: ON" else "Message fraud alerts: OFF",
                fontSize = 14.sp,
                fontWeight = FontWeight.Bold,
                color = TextPrimary
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = if (listenerOn) "New WhatsApp, SMS and Telegram messages are checked on this phone."
                else "Allow Nexus Shield to see notifications, so it can warn you about scam messages." +
                    if (Build.VERSION.SDK_INT >= 33) "\nIf the switch is grey: App info → ⋮ → Allow restricted settings, then try again." else "",
                fontSize = 12.sp,
                color = TextSecondary
            )
            if (listenerOn) Row(verticalAlignment = Alignment.CenterVertically) {
                var hide by remember { mutableStateOf(NotificationScamListener.hideScams) }
                Column(modifier = Modifier.weight(1f)) {
                    Text("Hide scam notifications", fontSize = 13.sp, color = TextPrimary)
                    Text("You see our warning instead. The message itself stays in the chat.", fontSize = 11.sp, color = TextSecondary)
                }
                Switch(
                    checked = hide,
                    onCheckedChange = { hide = it; NotificationScamListener.hideScams = it },
                    colors = SwitchDefaults.colors(checkedThumbColor = CyberBackground, checkedTrackColor = ThreatSafe)
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { context.open(Intent("android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS")) },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = CyberSurfaceVariant),
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Text(if (listenerOn) "Change" else "Turn on", fontSize = 13.sp, color = CyberCyan)
                }
                Button(
                    onClick = {
                        context.open(
                            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                                .setData(Uri.fromParts("package", context.packageName, null))
                        )
                    },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = CyberSurfaceVariant),
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Text("App info", fontSize = 13.sp, color = CyberCyan)
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        Text(
            text = "APPS WITH ACCESS",
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = TextSecondary,
            fontFamily = FontFamily.Monospace
        )
        Spacer(modifier = Modifier.height(8.dp))

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items(auditItems) { item ->
                PrivacyItemCard(
                    item = item,
                    isExpanded = expandedItem == item.permissionName,
                    onClick = {
                        expandedItem = if (expandedItem == item.permissionName) null else item.permissionName
                    }
                )
            }
        }
    }
}

@Composable
private fun PrivacyItemCard(
    item: PrivacyAuditItem,
    isExpanded: Boolean,
    onClick: () -> Unit
) {
    CyberCard(
        borderColor = if (item.grantedAppsCount == 0) CyberBorder else when (item.riskTier) {
            ThreatLevel.CRITICAL -> ThreatCritical.copy(alpha = 0.5f)
            ThreatLevel.HIGH -> ThreatHigh.copy(alpha = 0.5f)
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
                        text = item.friendlyName,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        color = TextPrimary
                    )
                }
                Text(
                    text = if (item.grantedAppsCount == 1) "1 app" else "${item.grantedAppsCount} apps",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (item.grantedAppsCount == 0) ThreatSafe else CyberCyan
                )
            }

            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = item.description,
                fontSize = 12.sp,
                color = TextSecondary,
                lineHeight = 16.sp
            )

            if (isExpanded) {
                Spacer(modifier = Modifier.height(10.dp))
                HorizontalDivider(color = CyberBorder)
                Spacer(modifier = Modifier.height(8.dp))

                Text(
                    text = "APPS:",
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextSecondary,
                    fontFamily = FontFamily.Monospace
                )
                Spacer(modifier = Modifier.height(4.dp))

                if (item.apps.isEmpty()) {
                    Text(
                        text = "None of your apps have this.",
                        fontSize = 12.sp,
                        color = ThreatSafe
                    )
                } else {
                    item.apps.forEach { appName ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(text = "•", color = CyberCyan, modifier = Modifier.padding(end = 6.dp))
                            Text(text = appName, fontSize = 12.sp, color = TextPrimary)
                        }
                    }
                }
            }
        }
    }
}
