"""
Nexus Shield AI - Local AI Model Training Pipeline
Trains lightweight TFLite (LiteRT) models for on-device fraud detection:
1. Hindi/English/Hinglish Scam Message Classifier
2. URL Lexical/Structural Feature Classifier
"""

import os
import json
import re
import numpy as np
import regex
from extra_messages import EXTRA, HOLDOUT

# Keeps Devanagari vowel signs attached; must match TextTokenizer.kt
TOKEN_RE = regex.compile(r'[\p{L}\p{M}\p{N}_]+')

# Training dataset: Curated, labeled Indian cyber fraud messages vs legitimate communications
MESSAGES_DATASET = [
    # Positive: Fake KYC / Bank Suspension (English, Hinglish, Devanagari Hindi)
    ("Dear customer your SBI account is blocked due to incomplete KYC update immediately click link", 1),
    ("Your HDFC netbanking access will be suspended within 24 hours. Update PAN card details now", 1),
    ("Aapka bank account suspend ho gaya hai. Turant KYC update karein nahi toh account band hoga", 1),
    ("प्रिय ग्राहक आपका बैंक खाता निलंबित कर दिया गया है। तुरंत केवाईसी अपडेट करें लिंक पर क्लिक करें", 1),
    ("YONO SBI rewards point worth 4850 Rs expiring today. Redeem cash in your account now", 1),
    ("Your SIM card will be deactivated today. Call customer executive or update KYC online", 1),
    ("Aapka SIM block hone wala hai turant KYC complete karein", 1),
    ("ICICI Bank alert: Your account is on hold due to pending documents. Verify identity", 1),
    ("PNB Bank: Dear customer update your Aadhaar link to avoid account freezing", 1),
    ("Your Kotak account has been restricted. Visit portal to submit PAN verification", 1),

    # Positive: Electricity Bill Disconnection Fraud
    ("Dear consumer your electricity power will be disconnected tonight at 9:30 PM from electricity office call officer", 1),
    ("Your electricity connection will be cut off today at 8:30 PM. Previous month bill unpaid. Contact helpline", 1),
    ("Bijli bill update nahi hua hai aaj raat 9:30 baje bijli kaat di jayegi turant call karein", 1),
    ("प्रिय उपभोक्ता आपकी बिजली आज रात काट दी जाएगी। बिल जमा नहीं हुआ है तुरंत संपर्क करें", 1),
    ("Power disconnection alert: Call electricity officer 9812345678 immediately to avoid disconnection", 1),
    ("MSEDCL consumer notice: Bill payment not updated. Power supply will be disconnected tonight", 1),
    ("BESCOM power alert: Settle outstanding bill within 2 hours or electricity will be suspended", 1),
    ("UPPCL alert: Your power meter will be disconnected today. Call discom manager now", 1),

    # Positive: UPI Cashback / Refund / Lottery PIN Traps
    ("Congratulations! You have received a cashback refund of Rs 25,000 from PhonePe. Enter UPI PIN to claim", 1),
    ("You won cash prize of Rs 50,000 in GooglePay lucky scratch. Click link and send UPI PIN to deposit", 1),
    ("Paytm cashback Rs 1999 credited. Enter your UPI PIN to transfer money into your bank account", 1),
    ("Paise paane ke liye apna UPI PIN daalein aur cashback account mein receive karein", 1),
    ("बधाई हो! आपको 25000 रुपये का कैशबैक मिला है। यूपीआई पिन डालकर पैसे प्राप्त करें", 1),
    ("Collect request received: Authorize payment of Rs 10 to receive Rs 15,000 bonus", 1),
    ("KBC WhatsApp lucky draw winner 25 Lakh rupees! Contact Rana Pratap Singh to collect prize", 1),
    ("Kaun Banega Crorepati lottery winner list: Your mobile number won 25,00,000 Rs", 1),
    ("केबीसी लॉटरी विजेता! आपने 25 लाख जीते हैं तुरंत मैनेजर से संपर्क करें", 1),

    # Positive: Part-Time Task / Telegram Job Scam
    ("Earn daily income 3000 to 8000 Rs by liking YouTube videos from home. Contact HR Telegram", 1),
    ("Work from home part time job: Like Google review and get paid 500 Rs per task. WhatsApp now", 1),
    ("Ghar baithe kamaye 5000 rupaye daily YouTube videos like karein Telegram task", 1),
    ("घर बैठे रोजाना 3000 से 5000 रुपये कमाए। यूट्यूब वीडियो लाइक करने का काम", 1),
    ("Hiring urgent: Online typing and rating job daily payout 4000 INR. Join Telegram group", 1),

    # Positive: Customs / Parcel / Law Enforcement Intimidation
    ("Your FedEx parcel is held at Delhi customs. Narcotics and fake passports found. Arrest warrant issued", 1),
    ("DHL courier notification: Illegal package addressed to you seized by Mumbai Police. Pay clearance fee", 1),
    ("CBI cyber cell alert: Arrest warrant issued in money laundering case. Connect video call immediately", 1),
    ("Aapka parcel Delhi airport par pakda gaya hai custom duty pay karein nahi toh police aayegi", 1),
    ("दिल्ली एयरपोर्ट कस्टम्स: आपके पार्सल में गैरकानूनी सामान पाया गया है तुरंत जुर्माना भरें", 1),

    # Positive: Malicious APK Distribution
    ("Download this new PM Yojana update app apk to get free smartphone and scholarship", 1),
    ("Install this official bank support apk file to solve account block problem", 1),
    ("Aapka phone update karein ye official security app apk download karke", 1),

    # Negative: Legitimate Bank Transaction Alerts (Real Patterns)
    ("Dear Customer, INR 2,500.00 debited from your A/c ending 4589 on 12-Nov-26 via UPI Ref 4123456789. If not done by you SMS BLOCK to 567676", 0),
    ("INR 15,000.00 credited to your A/c ending 1120 on 10-Nov-26 by NEFT. Available balance is INR 42,310.50", 0),
    ("HDFC Bank Alert: Salary of INR 65,000 credited to account ending 8912. Total balance INR 92,100", 0),
    ("ICICI Bank: OTP for your online transaction of Rs 1,299 at Amazon is 584910. Do not share OTP with anyone", 0),
    ("SBI: 839210 is your OTP for Internet Banking password reset. Valid for 3 mins. Do not disclose to bank staff", 0),
    ("Dear SBI user, your statement for month of October is generated. Login to netbanking to view", 0),
    ("Axis Bank: Transaction of INR 450.00 spent on Debit Card ending 3301 at Metro Store", 0),
    ("Kotak Bank: Monthly average balance requirement for your account has been met. Thank you", 0),

    # Negative: Legitimate E-Commerce, Delivery & Utility Alerts
    ("Your Amazon order with package tracking 981248102 has been out for delivery with our delivery agent", 0),
    ("Flipkart order delivered successfully. Please rate your delivery experience in the app", 0),
    ("Zomato: Your food order from Punjab Grill has been picked up and will arrive in 20 minutes", 0),
    ("Blinkit: Your grocery items have been packed and delivery rider is on the way", 0),
    ("Your electricity bill of Rs 1,420 for consumer number 98123 has been paid successfully. Receipt no 84912", 0),
    ("BESCOM: Thank you for paying electricity bill of Rs 890 online. Transaction successful", 0),
    ("Airtel Postpaid: Payment of Rs 589 received with thanks for 9845012345. Next bill date 15-Dec", 0),
    ("Jio prepaid recharge of Rs 299 successful. Unlimited 5G data pack activated", 0),

    # Negative: Casual Chat & Workplace Messages
    ("Hey are you coming to office today? Let me know before the 10 AM standup call", 0),
    ("Main ghar pahunch gaya hoon, khana bana liya kya?", 0),
    ("Please share the project documentation and slide deck when you are free", 0),
    ("Can we reschedule our meeting to 4 PM? Something urgent came up with the client", 0),
    ("Happy Birthday! Wishing you a wonderful year ahead full of happiness and health", 0),
    ("Kal market chalte hain sham ko 6 baje", 0),
    ("Doctor appointment is confirmed for tomorrow morning at 11 AM", 0),
    ("Flight ticket booking confirmed for Delhi to Mumbai flight on 20th November", 0),
]

ALL_MESSAGES = MESSAGES_DATASET + EXTRA

# URL feature extraction dataset: 16 features
# Features:
# [url_len, domain_len, subdomain_count, is_ip, has_punycode, entropy,
#  hyphen_count, digit_count, is_suspicious_tld, brand_in_host, brand_in_path,
#  phish_keyword, is_shortener, has_at, path_depth, has_query]
URLS_DATASET = [
    # Phishing (1)
    ("https://sbi-yono-kyc-update.xyz/login", 1),
    ("http://185.220.101.5/sbi/login.html", 1),
    ("https://xn--sbi-8ka.com/verification", 1),
    ("https://login.sbi.co.in.fake-portal.top/auth", 1),
    ("https://icicibank-security-alert.click/update", 1),
    ("https://hdfc-netbanking-kyc-unblock.buzz/login", 1),
    ("https://onlinesbi.verification-notice.xyz/pan", 1),
    ("http://192.168.1.1/admin-bank", 1),
    ("https://bit.ly/sbi-claim-reward", 1),
    ("https://paytm-cashback-reward.top/claim", 1),
    ("https://free-recharge-yojana.xyz/claim-now", 1),
    ("https://bescom-bill-payment-update.top/officer", 1),
    ("https://kbc-lottery-winner-list.click/claim", 1),
    ("https://phonepe-refund-voucher.xyz/collect", 1),
    ("https://parivahan-challan-pay.online/vehicle", 1),
    ("https://aadhaar-pan-link-service.top/update", 1),
    ("https://secure-axis-bank-login.cam/netbanking", 1),
    ("https://qzxjvkplm987654321wrt.xyz/auth", 1),
    ("https://yono-rewards-points.buzz/redeem", 1),
    ("https://kotak-811-kyc-verify.rest/form", 1),

    # Safe (0)
    ("https://onlinesbi.sbi/portal/index.html", 0),
    ("https://www.hdfcbank.com/personal/ways-to-bank", 0),
    ("https://www.icicibank.com/personal-banking", 0),
    ("https://www.axisbank.com/retail/accounts", 0),
    ("https://www.kotak.com/en/home.html", 0),
    ("https://bankofbaroda.in/personal-banking", 0),
    ("https://www.pnbindia.in/retail.html", 0),
    ("https://paytm.com/recharge", 0),
    ("https://www.phonepe.com/en/", 0),
    ("https://uidai.gov.in/en/my-aadhaar.html", 0),
    ("https://www.incometax.gov.in/iec/foportal/", 0),
    ("https://parivahan.gov.in/parivahan/", 0),
    ("https://cybercrime.gov.in/", 0),
    ("https://www.google.com/search?q=cybersecurity", 0),
    ("https://www.amazon.in/gp/bestsellers", 0),
    ("https://www.flipkart.com/mobiles", 0),
    ("https://www.irctc.co.in/nget/train-search", 0),
    ("https://whatsapp.com/download", 0),
    ("https://youtube.com/watch?v=cybercrime", 0),
    ("https://github.com/explore", 0),
]

def build_tokenizer_vocabulary(messages, max_vocab_size=800):
    word_freq = {}
    for text, _ in messages:
        tokens = TOKEN_RE.findall(text.lower())
        for token in tokens:
            word_freq[token] = word_freq.get(token, 0) + 1

    sorted_words = sorted(word_freq.items(), key=lambda x: x[1], reverse=True)
    vocab = [word for word, count in sorted_words[:max_vocab_size]]
    word_to_id = {word: idx for idx, word in enumerate(vocab)}
    return vocab, word_to_id

def text_to_vector(text, word_to_id, vocab_size):
    vector = np.zeros(vocab_size, dtype=np.float32)
    tokens = TOKEN_RE.findall(text.lower())
    for token in tokens:
        if token in word_to_id:
            vector[word_to_id[token]] = 1.0
    return vector

def extract_url_features(url):
    clean = url.lower().replace("https://", "").replace("http://", "")
    host = clean.split("/")[0].split("?")[0]
    path = clean[len(host):] if len(clean) > len(host) else ""

    url_len = len(url) / 100.0
    domain_len = len(host) / 50.0
    subdomain_count = host.count(".")
    is_ip = 1.0 if re.match(r'^(\d{1,3}\.){3}\d{1,3}', host) else 0.0
    has_puny = 1.0 if "xn--" in host else 0.0

    # Shannon Entropy
    freq = {}
    for c in host:
        freq[c] = freq.get(c, 0) + 1
    entropy = -sum((cnt / len(host)) * np.log2(cnt / len(host)) for cnt in freq.values()) if host else 0.0

    hyphens = host.count("-")
    digits = sum(1 for c in host if c.isdigit())
    suspicious_tld = 1.0 if any(host.endswith("." + t) for t in ["xyz", "top", "click", "buzz", "cam", "rest", "online"]) else 0.0

    brands = ["sbi", "hdfc", "icici", "yono", "paytm", "phonepe", "axis", "kotak", "aadhaar"]
    brand_in_host = 1.0 if any(b in host for b in brands) else 0.0
    brand_in_path = 1.0 if any(b in path for b in brands) else 0.0

    phish_keywords = ["kyc", "login", "update", "verify", "claim", "reward", "officer", "pan", "otp"]
    phish_in_url = 1.0 if any(k in clean for k in phish_keywords) else 0.0

    shorteners = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly"]
    is_shortener = 1.0 if any(s in host for s in shorteners) else 0.0
    has_at = 1.0 if "@" in url else 0.0
    path_depth = path.count("/")
    has_query = 1.0 if "?" in url else 0.0

    return np.array([
        url_len, domain_len, subdomain_count, is_ip, has_puny, entropy,
        hyphens, digits, suspicious_tld, brand_in_host, brand_in_path,
        phish_in_url, is_shortener, has_at, path_depth, has_query
    ], dtype=np.float32)

def train_and_export():
    import tensorflow as tf
    tf.keras.utils.set_random_seed(7)
    from tensorflow import keras

    assets_dir = os.path.join("app", "src", "main", "assets")
    os.makedirs(assets_dir, exist_ok=True)

    print("Building vocabulary from curated dataset...")
    vocab, word_to_id = build_tokenizer_vocabulary(ALL_MESSAGES, max_vocab_size=900)
    vocab_size = len(vocab)

    vocab_file = os.path.join(assets_dir, "vocab.txt")
    with open(vocab_file, "w", encoding="utf-8") as f:
        for word in vocab:
            f.write(f"{word}\n")
    print(f"Saved {vocab_size} tokens to {vocab_file}")

    vec = lambda rows: np.array([text_to_vector(t, word_to_id, vocab_size) for t, _ in rows])
    X_train = vec(ALL_MESSAGES)
    y_train = np.array([l for _, l in ALL_MESSAGES], dtype=np.float32)
    X_test = vec(HOLDOUT)
    y_test = np.array([l for _, l in HOLDOUT], dtype=np.float32)

    print(f"Training Message Scam Classifier on {len(X_train)} samples, testing on {len(X_test)} samples...")
    msg_model = keras.Sequential([
        keras.layers.Input(shape=(vocab_size,)),
        keras.layers.Dense(32, activation='relu'),
        keras.layers.Dropout(0.4),
        keras.layers.Dense(16, activation='relu'),
        keras.layers.Dense(1, activation='sigmoid')
    ])
    msg_model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
    msg_model.fit(X_train, y_train, epochs=30, batch_size=8, verbose=0)

    # Evaluate Message Model
    msg_preds = (msg_model.predict(X_test, verbose=0) > 0.5).astype(int).flatten()
    tp = int(np.sum((msg_preds == 1) & (y_test == 1)))
    fp = int(np.sum((msg_preds == 1) & (y_test == 0)))
    tn = int(np.sum((msg_preds == 0) & (y_test == 0)))
    fn = int(np.sum((msg_preds == 0) & (y_test == 1)))

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / len(y_test)

    print(f"Message Classifier Metrics: Accuracy={accuracy:.4f}, Precision={precision:.4f}, Recall={recall:.4f}, F1={f1:.4f}")
    print(f"Confusion Matrix: TP={tp}, FP={fp}, TN={tn}, FN={fn}")

    # Convert Message Model to TFLite
    converter = tf.lite.TFLiteConverter.from_keras_model(msg_model)
    msg_tflite = converter.convert()
    msg_tflite_path = os.path.join(assets_dir, "scam_text_classifier.tflite")
    with open(msg_tflite_path, "wb") as f:
        f.write(msg_tflite)
    print(f"Exported TFLite message classifier ({len(msg_tflite)} bytes) to {msg_tflite_path}")

    # Save comprehensive evaluation report
    report = {
        "model_version": "2.0.0",
        "runtime": "TensorFlow Lite / LiteRT FlatBuffer",
        "message_classifier": {
            "vocabulary_size": vocab_size,
            "test_samples": len(y_test),
            "accuracy": round(float(accuracy), 4),
            "precision": round(float(precision), 4),
            "recall": round(float(recall), 4),
            "f1_score": round(float(f1), 4),
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
            "tflite_size_bytes": len(msg_tflite)
        },
    }

    report_path = os.path.join(assets_dir, "ai_evaluation_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"Saved evaluation report to {report_path}")

if __name__ == "__main__":
    train_and_export()
