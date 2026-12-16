package org.nexus.shield.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.nexus.shield.core.model.ThreatIndicator
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.ui.theme.*

@Composable
fun CyberCard(
    modifier: Modifier = Modifier,
    borderColor: Color = CyberBorder,
    backgroundColor: Color = CyberSurface,
    content: @Composable ColumnScope.() -> Unit
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = backgroundColor,
        border = BorderStroke(1.dp, borderColor)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            content = content
        )
    }
}

@Composable
fun ThreatBadge(
    level: ThreatLevel,
    modifier: Modifier = Modifier
) {
    val (bgColor, textColor) = when (level) {
        ThreatLevel.CRITICAL -> Pair(ThreatCritical.copy(alpha = 0.2f), ThreatCritical)
        ThreatLevel.HIGH -> Pair(ThreatHigh.copy(alpha = 0.2f), ThreatHigh)
        ThreatLevel.WARNING -> Pair(ThreatWarning.copy(alpha = 0.2f), ThreatWarning)
        ThreatLevel.SAFE -> Pair(ThreatSafe.copy(alpha = 0.2f), ThreatSafe)
        ThreatLevel.INFORMATIONAL -> Pair(CyberBlue.copy(alpha = 0.2f), CyberBlue)
        ThreatLevel.UNKNOWN -> Pair(ThreatUnknown.copy(alpha = 0.2f), ThreatUnknown)
    }

    Box(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .background(bgColor)
            .border(1.dp, textColor.copy(alpha = 0.4f), RoundedCornerShape(8.dp))
            .padding(horizontal = 10.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = level.label,
            color = textColor,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            maxLines = 1,
            softWrap = false
        )
    }
}

@Composable
fun ThreatScoreBar(
    score: Int, // 0 - 100
    modifier: Modifier = Modifier
) {
    val progressColor = when {
        score >= 70 -> ThreatCritical
        score >= 40 -> ThreatHigh
        score >= 20 -> ThreatWarning
        else -> ThreatSafe
    }

    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "RISK SCORE",
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextSecondary,
                fontFamily = FontFamily.Monospace
            )
            Text(
                text = "$score / 100",
                fontSize = 14.sp,
                fontWeight = FontWeight.Bold,
                color = progressColor,
                fontFamily = FontFamily.Monospace
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        LinearProgressIndicator(
            progress = (score / 100f).coerceIn(0f, 1f),
            modifier = Modifier
                .fillMaxWidth()
                .height(8.dp)
                .clip(CircleShape),
            color = progressColor,
            trackColor = CyberSurfaceVariant
        )
    }
}

@Composable
fun ThreatIndicatorCard(
    indicator: ThreatIndicator,
    modifier: Modifier = Modifier
) {
    CyberCard(
        modifier = modifier,
        borderColor = when (indicator.level) {
            ThreatLevel.CRITICAL -> ThreatCritical.copy(alpha = 0.4f)
            ThreatLevel.HIGH -> ThreatHigh.copy(alpha = 0.4f)
            ThreatLevel.WARNING -> ThreatWarning.copy(alpha = 0.4f)
            else -> CyberBorder
        }
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = indicator.title,
                modifier = Modifier.weight(1f).padding(end = 8.dp),
                fontSize = 14.sp,
                fontWeight = FontWeight.Bold,
                color = TextPrimary
            )
            ThreatBadge(level = indicator.level)
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = indicator.description,
            fontSize = 13.sp,
            color = TextSecondary,
            lineHeight = 18.sp
        )
        if (!indicator.technicalDetail.isNullOrBlank()) {
            Spacer(modifier = Modifier.height(8.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(6.dp))
                    .background(CyberBackground)
                    .padding(8.dp)
            ) {
                Text(
                    text = indicator.technicalDetail,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = CyberCyan
                )
            }
        }
    }
}

@Composable
fun CyberMetricCard(
    title: String,
    value: String,
    subtitle: String,
    icon: ImageVector,
    accentColor: Color,
    modifier: Modifier = Modifier
) {
    CyberCard(
        modifier = modifier,
        borderColor = accentColor.copy(alpha = 0.3f)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.Top
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TextSecondary,
                    fontFamily = FontFamily.Monospace
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = value,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold,
                    color = accentColor
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    fontSize = 11.sp,
                    color = TextMuted
                )
            }
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(accentColor.copy(alpha = 0.15f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accentColor,
                    modifier = Modifier.size(22.dp)
                )
            }
        }
    }
}
