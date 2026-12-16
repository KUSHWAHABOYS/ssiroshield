package org.nexus.shield.domain.engine.message

import org.nexus.shield.core.model.ThreatLevel

/**
 * [strong] patterns describe the scam itself and are enough alone.
 * [weak] patterns only name its topic. They count when the message also pushes the reader to act,
 * so an ordinary message about a bill, a parcel or the police is not called fraud.
 */
internal class ScamRule(
    val id: String,
    val title: String,
    val scamType: String,
    val severity: ThreatLevel,
    val baseScore: Int,
    val explanation: String,
    strong: List<String>,
    weak: List<String> = emptyList()
) {
    val strong = strong.map(::rx)
    val weak = weak.map(::rx)
}

internal fun rx(pattern: String) = Regex("(?is)$pattern")

internal val URGENCY = listOf(
    rx("""\b(immediately|urgent(ly)?|today|tonight|within\s*\d+\s*(hours?|hrs?|minutes?)|last\s*chance|asap|final\s*notice|(8|9|10)[:.]?(30)?\s*pm|right\s*now|now)\b"""),
    rx("""\b(turant|aaj\s*raat|aaj\s*hi|jaldi|akhri\s*mauka|abhi)\b"""),
    rx("""(तुरंत|तुरन्त|आज\s*ही|आज\s*रात|अंतिम\s*अवसर|चेतावनी|अभी|घंटे\s*में)""")
)

internal val MONEY = listOf(
    rx("""(\brs\.?|\binr|₹|\$)\s*[0-9,]+"""),
    rx("""\b(lakhs?|crores?|bonus|cashback|prize|rupees|rupa?ye)\b"""),
    rx("""(रुपये|रुपए|लाख\s|करोड़|कैशबैक|इनाम)""")
)

/** Asks the reader to do something. */
internal val CALL_TO_ACTION = listOf(
    rx("""\b(click|tap|call|contact|whatsapp\s*(us|now)|pay|send|submit|download|install|enter|redeem|claim|join|verify)\b"""),
    rx("""\b(karein|kare|kijiye|daalein|dalein|bhejein|bhej\s*do)\b"""),
    rx("""(क्लिक\s*कर|कॉल\s*कर|संपर्क\s*कर|भुगतान\s*कर|डाउनलोड\s*कर|इंस्टॉल\s*कर|भेजें|भरें|डालें|डालकर|जुड़ें)""")
)

/** Genuine banks say "never share your OTP or PIN". */
internal val SAFETY_ADVICE = listOf(
    rx("""\b(never|do\s*not|don'?t|dont)\b.{0,30}\b(share|enter|disclose|click|reveal|give|install|download)\b"""),
    rx("""\b(share|enter|disclose)\b.{0,20}\b(na|mat)\s*kar"""),
    rx("""(साझा|शेयर|क्लिक|दर्ज|इंस्टॉल).{0,15}(न\s*कर|ना\s*कर|मत\s*कर|नहीं\s*कर)"""),
    rx("""(ओटीपी|otp|पिन|pin|पासवर्ड).{0,40}(किसी|कभी).{0,30}(न|ना|मत|नहीं)\s""")
)

private const val BLOCK_EN = """(block(ed)?|suspend(ed)?|deactivat(ed)?|clos(ed)?|blacklist(ed)?|restrict(ed)?|fr[eo]+ze[n]?|expired?|terminated?|on\s*hold)"""
private const val BLOCK_HINGLISH = """(block|band|suspend|deactivate|hold)\s*(ho|hone|hoga|kar|kr)"""

internal val SCAM_RULES = listOf(
    ScamRule(
        "SCAM_BANK_KYC", "Fake KYC / Account Block Threat", "Banking & KYC Fraud", ThreatLevel.CRITICAL, 55,
        "Fraudsters pretend your account, SIM or PAN is blocked so that you panic and hand over your details.",
        strong = listOf(
            """\b(kyc|pan(\s*card)?|aa?dhaar|account|a/c|sim(\s*card)?|yono|net\s*banking|netbanking|debit\s*card|credit\s*card|wallet|fastag)\b.{0,60}\b(will\s*be|has\s*been|have\s*been|has|is|are|get|getting|to\s*be)\s+(\w+\s+)?$BLOCK_EN\b""",
            """\b(kyc|pan|account|khata|sim|yono|fastag)\b.{0,60}\b$BLOCK_HINGLISH""",
            """(खाता|खाते|अकाउंट|केवाईसी|सिम|एटीएम|कार्ड).{0,60}(ब्लॉक|बंद|निलंबित|सस्पेंड).{0,12}(हो|कर|जाएगा|दिया|किया)""",
            """\b(update|verify|complete|submit)\b.{0,25}\b(kyc|pan|aa?dhaar)\b.{0,60}(\bnow\b|immediately|\btoday\b|click|avoid|turant|http|\blink\b)""",
            """\b(kyc|pan\s*card|aa?dhaar)\b.{0,40}\b(update|verify|complete|pending|expired?)\b.{0,60}(immediately|click|avoid|turant|http|\blink\b|blacklist)""",
            """\b(turant|jaldi)\b.{0,60}\b(kyc|pan|account)\b.{0,60}\b(update|complete|verify|unblock|karein)\b""",
            """\bavoid\b.{0,20}\baccount\b.{0,20}(suspen|block|clos|freez)""",
            """केवाईसी.{0,30}(अपडेट|पूरा|पूरी).{0,12}कर.{0,40}(तुरंत|लिंक|क्लिक|कॉल|बंद)""",
            """(तुरंत|जल्दी).{0,40}केवाईसी"""
        ),
        weak = listOf("""\b(kyc|pan\s*card|unblock|pending\s*documents|account.{0,25}(hold|restricted))\b""", """(केवाईसी|पैन\s*कार्ड)""")
    ),
    ScamRule(
        "SCAM_ELECTRICITY_BILL", "Electricity Disconnection Threat", "Utility Bill Scam", ThreatLevel.CRITICAL, 60,
        "Scammers threaten to cut your power tonight so that you call them or install their app. Check dues only in your power company's official app.",
        strong = listOf(
            """\b(electricity|power|bijli|meter|connection)\b.{0,80}\b(disconnect(ed|ion)?|cut\s*off|be\s*cut|be\s*suspended|kaat|kat\s*ja)""",
            """\b(electricity|discom|bijli)\s*(officer|manager|adhikari)\b""",
            """(बिजली|कनेक्शन|पावर).{0,80}(काट|कट\s*जाए|डिस्कनेक्ट)"""
        ),
        weak = listOf(
            """\bbill\b.{0,40}\b(not\s*(been\s*)?updated|unpaid|outstanding|overdue)\b""",
            """\b(bescom|msedcl|uppcl|dhbvn|tneb|discom)\b""",
            """बिल.{0,30}(अपडेट|जमा)\s*नहीं"""
        )
    ),
    ScamRule(
        "SCAM_UPI_CASHBACK", "UPI PIN / Fake Cashback Trap", "UPI & Refund Scam", ThreatLevel.CRITICAL, 65,
        "A UPI PIN is only ever entered to SEND money. You never need it to receive money or cashback.",
        strong = listOf(
            """\bupi\s*pin\b.{0,100}\b(receive|get|claim|credit|cashback|won|prize|reward|refund|deposit|transfer\s*money)\b""",
            """\b(receive|claim|cashback|won|prize|reward|refund|paise\s*paane)\b.{0,100}\bupi\s*pin\b""",
            """\b(paise|paisa)\s*(paane|lene).{0,30}\bpin\b""",
            """(यूपीआई\s*)?पिन.{0,15}(डाल|दर्ज|भर).{0,60}(प्राप्त|पैसे|कैशबैक|इनाम|पाएं)""",
            """(कैशबैक|इनाम|पैसे).{0,60}पिन.{0,15}(डाल|दर्ज)""",
            """\b(authori[sz]e|approve)\b.{0,50}\bto\s*receive\b"""
        ),
        weak = listOf(
            """\b(cashback|scratch\s*card|reward\s*points?|rewards?)\b""",
            """\brefund\b.{0,60}\b(submit|click|claim|link|approved)\b""",
            """कैशबैक"""
        )
    ),
    ScamRule(
        "SCAM_PART_TIME_JOB", "Part-Time Task / Telegram Job Scam", "Employment & Task Fraud", ThreatLevel.HIGH, 45,
        "These jobs pay a little at first, then ask for a deposit that you never get back.",
        strong = listOf(
            """\b(earn|income|payout|paid|kama\w*)\b.{0,50}\b(daily|per\s*day|monthly|roz|per\s*task|in\s*one\s*day)\b.{0,80}\b(home|job|task|telegram|whatsapp|youtube|like|contact|join)""",
            """\b(daily|roz)\b.{0,30}\b(earn|income|payout|kama\w*)\b.{0,80}\b(home|job|task|telegram|whatsapp|youtube|like|contact|join)""",
            """\b(work\s*from\s*home|part[\-\s]?time|online\s*typing)\b.{0,80}\b(earn|income|paid|payout|registration\s*fee)\b""",
            """\b(lik(e|ing)|subscrib(e|ing)|rating)\b.{0,40}\b(youtube|videos?|channels?|google\s*reviews?)\b.{0,60}\b(earn|paid|income|task)\b""",
            """घर\s*बैठे.{0,40}(कमा|रुपये)""",
            """(रोज|रोजाना)\s.{0,30}कमा(ए|एं|ओ|ई)"""
        ),
        weak = listOf("""\b(part[\-\s]?time\s*job|work\s*from\s*home|contact\s*hr|hiring)\b""", """पार्ट\s*टाइम""")
    ),
    ScamRule(
        "SCAM_PARCEL_CUSTOMS", "Fake Police / Customs / Digital Arrest", "Law Enforcement & Courier Scam", ThreatLevel.CRITICAL, 60,
        "There is no such thing as a 'digital arrest'. Police, CBI and Customs never take money or question you on a video call.",
        strong = listOf(
            """\b(fedex|dhl|customs?|courier|parcel|package)\b.{0,100}\b(narcotics?|drugs?|illegal|seized|arrest|contraband|fake\s*passports?|unpaid\s*duty|pakda)\b""",
            """\b(digital\s*arrest|arrest\s*warrant)\b""",
            """\b(customs?|clearance)\b.{0,20}\b(fee|duty|charge|penalty)\b.{0,40}\b(pay|immediately|police|arrest|karein)\b""",
            """\bpay\b.{0,20}\b(clearance|customs?)\b""",
            """(पार्सल|कस्टम).{0,80}(ड्रग्स|गैरकानूनी|अवैध|जब्त|गिरफ्तार|जुर्माना)""",
            """डिजिटल\s*अरेस्ट.{0,120}(कॉल|पैसे|जांच|जाँच)""",
            """\bmoney\s*laundering\b.{0,60}\b(call|immediately|your)\b"""
        ),
        weak = listOf(
            """\b(customs?|cbi|police|parcel|package|india\s*post)\b.{0,60}\b(fee|penalty|duty|fine|case|pay|arrest)\b""",
            """(पुलिस|सीबीआई|कस्टम).{0,60}(जुर्माना|गिरफ्तार|केस)""",
            """\bchallan\b.{0,40}\b(pending|unpaid|pay)\b"""
        )
    ),
    ScamRule(
        "SCAM_LOTTERY_KBC", "KBC / Lottery Fraud", "Lottery Fraud", ThreatLevel.CRITICAL, 55,
        "You cannot win a lottery that you never entered. They will ask for a 'tax' or 'fee' first.",
        strong = listOf(
            """\b(lottery|lucky\s*draw|lucky\s*scratch|kbc|kaun\s*banega\s*crorepati)\b.{0,80}\b(won|win|winner|lakhs?|crores?|select|prize)\b""",
            """\b(you|aapne|your\s*number)\b.{0,20}\b(have\s*)?(won|jeet\w*)\b.{0,40}(prize|cash|lakh|crore|\brs\b|₹|lottery)""",
            """(लॉटरी|केबीसी|लकी\s*ड्रॉ).{0,80}(जीत|लाख|करोड़|विजेता|इनाम)""",
            """(आपने|आपका\s*नंबर).{0,40}(जीता|जीते|जीती).{0,60}(मैनेजर|संपर्क|इनाम|लॉटरी)"""
        ),
        weak = listOf("""\b(lottery|lucky\s*draw)\b""", """लॉटरी""")
    ),
    ScamRule(
        "SCAM_APK_ATTACHMENT", "App File (APK) Sent in a Message", "Malware Sideload", ThreatLevel.CRITICAL, 55,
        "Banks, courts and RTO never send apps in a message. These files often steal your SMS and OTPs. Do not install.",
        strong = listOf(
            """(challan|kyc|bank|invitation|invite|yojana|reward|rto|bill|update|support|kisan|card|security).{0,80}\bapk\b""",
            """\bapk\b.{0,80}(challan|kyc|bank|invitation|yojana|reward|rto|bill|security|kist)""",
            """\b(install|download)\b.{0,30}\b(anydesk|teamviewer|quick\s*support|rustdesk|screen\s*share)\b"""
        ),
        weak = listOf("""\.apk\b""", """\bapk\b.{0,40}\b(install|download)\b|\b(install|download)\b.{0,40}\bapk\b""", """एपीके""")
    ),
    ScamRule(
        "SCAM_LOAN_INVESTMENT", "Loan / Investment Trap", "Loan & Investment Fraud", ThreatLevel.HIGH, 45,
        "Guaranteed returns do not exist, and a genuine lender never asks for a fee before giving a loan.",
        strong = listOf(
            """\b(loan|lottery|lakh|prize|job)\b.{0,80}\b(processing|registration|advance)\s*fees?\b""",
            """\bguaranteed\b.{0,40}\b(returns?|profits?|income)\b|\b(tips|trading)\b.{0,40}\bguaranteed\b|\bguaranteed\s*stock\b""",
            """\binvest\b.{0,30}\d+.{0,40}\b(get|earn)\b.{0,15}\d+""",
            """\b(pay|loan)\b.{0,80}\b(photos?|contacts)\b.{0,40}\b(contacts|family|viral|send)\b"""
        )
    ),
    ScamRule(
        "SCAM_IMPERSONATION", "Someone Pretending to Be Family", "Impersonation Fraud", ThreatLevel.HIGH, 45,
        "Before sending money, call the person on the number you already have for them.",
        strong = listOf(
            """\b(new\s*number|phone\s*(broke|lost)|accident|hospital)\b.{0,100}\b(send|transfer|bhej)\b.{0,40}(money|\brs\b|₹|\d{3,}|upi)""",
            """\b(by\s*mistake|galti\s*se)\b.{0,60}\b(sent|transfer\w*|credited|bhej|chale)\b.{0,100}\b(return|send\s*back|wapas|refund)\b"""
        )
    )
)
