package org.nexus.shield

import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.domain.engine.message.MessageSecurityAnalyzer

class MessageSecurityAnalyzerTest {

    private lateinit var analyzer: MessageSecurityAnalyzer

    @Before
    fun setUp() {
        analyzer = MessageSecurityAnalyzer()
    }

    @Test
    fun testElectricityBillDisconnectionScamEnglish() {
        val message = "Dear consumer, your electricity power will be disconnected tonight at 9:30 PM from electricity office because previous month bill was not updated. Please immediately call electricity officer 9811223344."
        val report = analyzer.analyzeMessage(message)

        assertTrue(report.detectedScamTypes.contains("Utility Bill Scam"))
        assertTrue(report.riskScore >= 70)
        assertEquals(ThreatLevel.CRITICAL, report.threatLevel)
        assertTrue(report.urgencyScore >= 50)
        assertTrue(report.extractedPhoneNumbers.isNotEmpty())
    }

    @Test
    fun testElectricityBillDisconnectionScamHindi() {
        val message = "प्रिय उपभोक्ता, आपकी बिजली का पावर आज रात काट दिया जाएगा क्योंकि पिछले महीने का बिल अपडेट नहीं हुआ है। तुरंत अधिकारी से संपर्क करें।"
        val report = analyzer.analyzeMessage(message)

        assertEquals("Hindi (Devanagari)", report.detectedLanguage)
        assertTrue(report.detectedScamTypes.contains("Utility Bill Scam"))
        assertEquals(ThreatLevel.CRITICAL, report.threatLevel)
    }

    @Test
    fun testFakeKycBankSuspensionHinglish() {
        val message = "Dear customer, aapka SBI YONO account block ho gaya hai. Turant pan card update karein nahi toh account permanent band hoga: https://sbi-yono-kyc-update.xyz"
        val report = analyzer.analyzeMessage(message)

        assertEquals("Hinglish (Hindi in Latin script)", report.detectedLanguage)
        assertTrue(report.detectedScamTypes.contains("Banking & KYC Fraud"))
        assertEquals(ThreatLevel.CRITICAL, report.threatLevel)
        assertTrue(report.extractedUrls.isNotEmpty())
        assertTrue(report.indicators.any { it.id == "MALICIOUS_LINK_INSIDE_MESSAGE" })
    }

    @Test
    fun testUpiCashbackPinTrap() {
        val message = "Congratulations! You have received a cashback reward of Rs 25,000 from PhonePe. Enter your UPI PIN to claim money into your bank account."
        val report = analyzer.analyzeMessage(message)

        assertTrue(report.detectedScamTypes.contains("UPI & Refund Scam"))
        assertEquals(ThreatLevel.CRITICAL, report.threatLevel)
        assertTrue(report.hasMonetaryIncentive)
        assertTrue(report.indicators.any { it.id == "SCAM_UPI_CASHBACK" })
    }

    @Test
    fun testPartTimeJobYouTubeLikeScam() {
        val message = "Part time job offer: Earn daily income 5000 Rs by liking YouTube videos from home. Contact HR Telegram @task_manager_india."
        val report = analyzer.analyzeMessage(message)

        assertTrue(report.detectedScamTypes.contains("Employment & Task Fraud"))
        assertTrue(report.threatLevel in listOf(ThreatLevel.HIGH, ThreatLevel.CRITICAL))
    }

    @Test
    fun testCustomsParcelExtortionScam() {
        val message = "Your FedEx parcel held at Delhi Airport customs due to unpaid duty. Narcotics detected, police arrest warrant issued. Pay clearance fee immediately."
        val report = analyzer.analyzeMessage(message)

        assertTrue(report.detectedScamTypes.contains("Law Enforcement & Courier Scam"))
        assertEquals(ThreatLevel.CRITICAL, report.threatLevel)
        assertTrue(report.urgencyScore > 0)
    }

    @Test
    fun testLegitimateTransactionSmsNotFlaggedAsScam() {
        val message = "Dear Customer, INR 1,500.00 debited from your A/c ending 1234 on 12-Nov-26 via UPI Ref 4123456789. If not done by you, SMS BLOCK to 567676."
        val report = analyzer.analyzeMessage(message)

        assertEquals(ThreatLevel.SAFE, report.threatLevel)
        assertTrue(report.riskScore < 20)
        assertTrue(report.detectedScamTypes.isEmpty())
    }

    @Test
    fun testOtpSanitization() {
        val messageWithOtp = "Your verification OTP is 482910 for transaction on Amazon. Never share OTP."
        val sanitized = org.nexus.shield.core.util.SecurityUtils.sanitizeSensitiveData(messageWithOtp)
        assertFalse(sanitized.contains("482910"))
        assertTrue(sanitized.contains("[MASKED_CODE]"))
    }

    /** Real-style messages with the AI score the shipped model gives them. */
    @Test
    fun sampleMessagesAreSortedCorrectly() {
        val lines = javaClass.getResourceAsStream("/messages.tsv")!!.bufferedReader().readLines()
        assertTrue(lines.size > 150)
        for (line in lines) {
            val (label, score, text) = line.split("\t", limit = 3)
            val level = MessageSecurityAnalyzer { score.toFloat() }.analyzeMessage(text).threatLevel
            val alarmed = level == ThreatLevel.CRITICAL || level == ThreatLevel.HIGH
            assertEquals(text, label == "1", alarmed)
        }
    }
}
