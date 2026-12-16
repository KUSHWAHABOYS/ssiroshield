package org.nexus.shield.ui.screens.history

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.nexus.shield.core.model.ScanResult
import org.nexus.shield.data.repository.ThreatHistoryRepository
import org.nexus.shield.ui.components.CyberCard
import org.nexus.shield.ui.components.ThreatBadge
import org.nexus.shield.ui.theme.*
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ThreatHistoryScreen(
    onBack: () -> Unit
) {
    val history by ThreatHistoryRepository.scanHistory.collectAsState()
    val dateFormat = remember { SimpleDateFormat("dd MMM yyyy, HH:mm", Locale.getDefault()) }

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
                    text = "SCAN HISTORY",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "Saved only on this phone",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
            if (history.isNotEmpty()) {
                IconButton(onClick = { ThreatHistoryRepository.clearHistory() }) {
                    Icon(
                        imageVector = Icons.Default.Delete,
                        contentDescription = "Clear History",
                        tint = TextSecondary
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        if (history.isEmpty()) {
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "No scans yet.",
                    color = TextMuted,
                    fontSize = 13.sp
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(history, key = { it.id }) { scan ->
                    HistoryItemCard(scan = scan, formattedDate = dateFormat.format(Date(scan.timestamp)))
                }
            }
        }
    }
}

@Composable
private fun HistoryItemCard(
    scan: ScanResult,
    formattedDate: String
) {
    CyberCard(
        borderColor = when (scan.threatLevel) {
            org.nexus.shield.core.model.ThreatLevel.CRITICAL -> ThreatCritical.copy(alpha = 0.5f)
            org.nexus.shield.core.model.ThreatLevel.HIGH -> ThreatHigh.copy(alpha = 0.5f)
            org.nexus.shield.core.model.ThreatLevel.WARNING -> ThreatWarning.copy(alpha = 0.5f)
            else -> CyberBorder
        }
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = scan.title,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = formattedDate,
                    fontSize = 11.sp,
                    color = TextMuted,
                    fontFamily = FontFamily.Monospace
                )
            }
            ThreatBadge(level = scan.threatLevel)
        }

        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = scan.summary,
            fontSize = 12.sp,
            color = TextSecondary
        )

        Spacer(modifier = Modifier.height(6.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(CyberBackground, MaterialTheme.shapes.small)
                .padding(8.dp)
        ) {
            Text(
                text = scan.rawTarget,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                color = CyberCyan,
                maxLines = 3,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis
            )
        }
    }
}
