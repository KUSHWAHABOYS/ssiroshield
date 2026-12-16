package org.nexus.shield.ui.screens.emergency

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.nexus.shield.ui.components.CyberCard
import org.nexus.shield.ui.components.open
import org.nexus.shield.ui.theme.*

@Composable
fun EmergencyScreen(
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val scrollState = rememberScrollState()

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
                    text = "FRAUD EMERGENCY",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    color = ThreatCritical,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "What to do right now",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Direct 1930 Call Card
        CyberCard(
            borderColor = ThreatCritical,
            backgroundColor = CyberSurface
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = Icons.Default.PhoneInTalk,
                    contentDescription = null,
                    tint = ThreatCritical,
                    modifier = Modifier.size(36.dp)
                )
                Spacer(modifier = Modifier.width(16.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "NATIONAL CYBERCRIME HELPLINE",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = TextSecondary,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = "1930",
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Black,
                        color = ThreatCritical,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = "Call as soon as you can. The sooner you report, the better the chance that the money is frozen before it is withdrawn.",
                fontSize = 12.sp,
                color = TextSecondary,
                lineHeight = 17.sp
            )

            Spacer(modifier = Modifier.height(16.dp))

            Button(
                onClick = {
                    val intent = Intent(Intent.ACTION_DIAL).apply {
                        data = Uri.parse("tel:1930")
                    }
                    context.open(intent)
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                colors = ButtonDefaults.buttonColors(containerColor = ThreatCritical),
                shape = RoundedCornerShape(10.dp)
            ) {
                Icon(Icons.Default.Call, contentDescription = null, tint = Color.White)
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = "CALL 1930",
                    color = Color.White,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Official Portal Button
        OutlinedButton(
            onClick = {
                val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://cybercrime.gov.in"))
                context.open(intent)
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = CyberCyan),
            shape = RoundedCornerShape(10.dp)
        ) {
            Icon(Icons.Default.Public, contentDescription = null, tint = CyberCyan)
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = "CYBERCRIME.GOV.IN",
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace
            )
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Step by Step Incident SOP
        Text(
            text = "IMMEDIATE ACTIONS IF COMPROMISED",
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = TextSecondary,
            fontFamily = FontFamily.Monospace
        )
        Spacer(modifier = Modifier.height(10.dp))

        SopActionCard(
            stepNumber = "1",
            title = "Block Debited Accounts & UPI",
            action = "Call your bank's emergency debit card / net banking blocking number immediately. Ask them to block UPI too."
        )
        Spacer(modifier = Modifier.height(10.dp))

        SopActionCard(
            stepNumber = "2",
            title = "Preserve Digital Evidence",
            action = "Take screenshots of WhatsApp chats, SMS, caller phone numbers, and bank SMS with 12-digit transaction UTR / RRN numbers. DO NOT delete the scam message."
        )
        Spacer(modifier = Modifier.height(10.dp))

        SopActionCard(
            stepNumber = "3",
            title = "Disconnect Any Remote Screen Sharing",
            action = "If you installed AnyDesk, TeamViewer, RustDesk, or an APK sent by the scammer, turn on Airplane Mode immediately and uninstall the application."
        )
        Spacer(modifier = Modifier.height(10.dp))

        SopActionCard(
            stepNumber = "4",
            title = "File Official NCRP Complaint",
            action = "Submit the transaction details and screenshots on cybercrime.gov.in and obtain an official Acknowledgement Number (ACK No.) for police and bank claim."
        )
        Spacer(modifier = Modifier.height(16.dp))
    }
}

@Composable
private fun SopActionCard(
    stepNumber: String,
    title: String,
    action: String
) {
    CyberCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.Top
        ) {
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .background(CyberCyan.copy(alpha = 0.2f), RoundedCornerShape(8.dp)),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = stepNumber,
                    color = CyberCyan,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = action,
                    fontSize = 12.sp,
                    color = TextSecondary,
                    lineHeight = 17.sp
                )
            }
        }
    }
}
