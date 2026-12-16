package org.nexus.shield.ui.screens.message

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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.nexus.shield.core.model.MessageAnalysisReport
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.core.Protection
import org.nexus.shield.data.repository.ThreatHistoryRepository
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.FactCheck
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
fun MessageScannerScreen(
    initialText: String? = null,
    onBack: () -> Unit
) {
    val scrollState = rememberScrollState()
    val scope = rememberCoroutineScope()
    val focus = LocalFocusManager.current

    var messageInput by rememberSaveable { mutableStateOf(initialText ?: "") }
    var scanResult by remember { mutableStateOf<MessageAnalysisReport?>(null) }
    var sharedHandled by rememberSaveable { mutableStateOf(false) }

    fun scan(text: String, save: Boolean) {
        focus.clearFocus()
        scope.launch {
            val report = withContext(Dispatchers.Default) { Protection.messages.analyzeMessage(text) }
            scanResult = report
            if (save) ThreatHistoryRepository.recordMessage(report)
        }
    }

    LaunchedEffect(initialText) {
        if (!initialText.isNullOrBlank()) {
            messageInput = initialText
            scan(initialText, save = !sharedHandled)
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
                    text = "MESSAGE SCANNER",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "Hindi, English and Hinglish",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Input Card
        CyberCard {
            Text(
                text = "MESSAGE",
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextSecondary,
                fontFamily = FontFamily.Monospace
            )
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedTextField(
                value = messageInput,
                onValueChange = { messageInput = it },
                modifier = Modifier.fillMaxWidth(),
                placeholder = {
                    Text(
                        "Paste an SMS or WhatsApp message. It never leaves your phone.",
                        color = TextMuted
                    )
                },
                minLines = 4,
                maxLines = 8,
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = CyberCyan,
                    unfocusedBorderColor = CyberBorder,
                    focusedTextColor = TextPrimary,
                    unfocusedTextColor = TextPrimary,
                    cursorColor = CyberCyan
                ),
                trailingIcon = {
                    if (messageInput.isNotEmpty()) {
                        IconButton(onClick = { messageInput = ""; scanResult = null }) {
                            Icon(Icons.Default.Clear, contentDescription = "Clear", tint = TextMuted)
                        }
                    }
                }
            )

            Spacer(modifier = Modifier.height(12.dp))

            Button(
                onClick = {
                    if (messageInput.isNotBlank()) {
                        scan(messageInput, save = true)
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CyberCyan),
                shape = RoundedCornerShape(10.dp),
                enabled = messageInput.isNotBlank()
            ) {
                Icon(Icons.AutoMirrored.Filled.FactCheck, contentDescription = null, tint = CyberBackground)
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "CHECK MESSAGE",
                    color = CyberBackground,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Safe Test Fraud Samples
        Text(
            text = "TRY AN EXAMPLE",
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            color = TextSecondary,
            fontFamily = FontFamily.Monospace
        )
        Spacer(modifier = Modifier.height(8.dp))

        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = {
                        messageInput = "Dear consumer, your electricity power will be disconnected tonight at 9:30 PM from electricity office because previous month bill was not updated. Please immediately call electricity officer 9811223344."
                        scan(messageInput, save = false)
                    },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = ThreatCritical)
                ) {
                    Text("Electricity bill", fontSize = 11.sp)
                }

                OutlinedButton(
                    onClick = {
                        messageInput = "Aapka SBI YONO account block ho gaya hai. Turant KYC update karein nahi toh account permanent band hoga: https://sbi-yono-kyc-update.xyz"
                        scan(messageInput, save = false)
                    },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = ThreatCritical)
                ) {
                    Text("Fake KYC", fontSize = 11.sp)
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = {
                        messageInput = "Congratulations! You have received a cashback refund of Rs 25,000 from PhonePe. Enter your UPI PIN to claim money in your account."
                        scan(messageInput, save = false)
                    },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = ThreatCritical)
                ) {
                    Text("UPI cashback", fontSize = 11.sp)
                }

                OutlinedButton(
                    onClick = {
                        messageInput = "Dear Customer, INR 1,500.00 debited from your A/c ending 1234 on 12-Nov-26 via UPI Ref 4123456789. If not done by you, SMS BLOCK to 567676."
                        scan(messageInput, save = false)
                    },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = ThreatSafe)
                ) {
                    Text("Real bank SMS", fontSize = 11.sp)
                }
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Results Section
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
                            text = result.detectedScamTypes.firstOrNull() ?: "No scam pattern found",
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            color = TextPrimary
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "Detected Language: ${result.detectedLanguage}",
                            fontSize = 12.sp,
                            color = CyberCyan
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
                        else -> ThreatSafe
                    },
                    fontWeight = FontWeight.SemiBold
                )

                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Urgency: ${result.urgencyScore}%",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = TextSecondary
                    )
                    Text(
                        text = result.aiScore?.let { "AI scam score: ${"%.0f".format(it * 100)}%" } ?: "AI: off",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = CyberCyan
                    )
                }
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
