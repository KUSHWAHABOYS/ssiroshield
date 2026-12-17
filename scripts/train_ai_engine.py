"""
Nexus Shield AI - Local AI Model Training Pipeline
Trains the on-device scam-message classifier.

Usage: python scripts/train_ai_engine.py DATA_DIR, where DATA_DIR holds
  smishing.csv  dataset/final_dataset_output.csv from github.com/reportsmishing/Smishing-Dataset-IMC25 (CC-BY 4.0)
  sms.tsv       the UCI SMS Spam Collection (CC-BY 4.0)
"""

import os
import json
import re
import numpy as np
import regex
import bank_messages
from extra_messages import EXTRA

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

TOKEN_SKIP = regex.compile(r'(https?://|www\.)\S+|\S+@\S+|<[^>]*>')


def tokens(text):
    """Words only: links and numbers are judged by other rules. Must match TextTokenizer.kt."""
    clean = TOKEN_SKIP.sub(" ", text.lower())
    return [t for t in TOKEN_RE.findall(clean) if not any(c.isdigit() for c in t)]


def text_to_vector(text, word_to_id, size):
    v = np.zeros(size, dtype=np.float32)
    for t in tokens(text):
        if t in word_to_id:
            v[word_to_id[t]] = 1.0
    return v


def load_public(data_dir):
    """Real messages. Reports that start with the same words are copies of one scam, so a whole group
    goes either to training or to testing. Otherwise the test would only measure memory."""
    import pandas as pd
    import zlib
    d = pd.read_csv(os.path.join(data_dir, "smishing.csv"), low_memory=False)
    d = d[d.language.isin(["English", "Hindi"]) & ~d.scam_type.isin(["wrong number", "spam"]) & d.text.notna()]
    learn, test, seen = [], [], set()
    for r in d.itertuples():
        entity = "" if not isinstance(r.named_entity, str) else r.named_entity.split(",")[0].strip("[]' ")
        words = tokens(str(r.text))
        key = " ".join(words)
        if len(words) < 4 or key in seen:
            continue
        seen.add(key)
        is_test = zlib.crc32(" ".join(words[:4]).encode()) % 4 == 0
        (test if is_test else learn).append(str(r.text).replace("<NAMED_ENTITY>", entity))
    chats = [l.rstrip("\n").split("\t", 1) for l in open(os.path.join(data_dir, "sms.tsv"), encoding="utf-8")]
    chats = list(dict.fromkeys(t for l, t in chats if l == "ham"))
    half = len(chats) // 2
    return learn, test, chats[:half], chats[half:]


def train_and_export(data_dir):
    import tensorflow as tf
    from tensorflow import keras
    tf.keras.utils.set_random_seed(7)
    assets = os.path.join("app", "src", "main", "assets")

    scam_learn, scam_test, chat_a, chat_b = load_public(data_dir)
    genuine = bank_messages.fill(bank_messages.TRAIN, 1600, 1)
    own = MESSAGES_DATASET + EXTRA
    train = ([(t, 1, 1.0) for t in scam_learn] + [(t, 0, 2.0) for t in chat_a] +
             [(t, 0, 3.0) for t in genuine] + [(t, y, 12.0) for t, y in own])
    print(len(scam_learn), "reported scams,", len(chat_a), "chats,", len(genuine), "genuine notices,", len(own), "own")

    freq = {}
    for t, _, w in train:
        for k in set(tokens(t)):
            freq[k] = freq.get(k, 0) + (5 if w == 12.0 else 1)
    vocab = [k for k, c in sorted(freq.items(), key=lambda x: (-x[1], x[0])) if c >= 4][:4000]
    ids = {k: i for i, k in enumerate(vocab)}
    open(os.path.join(assets, "vocab.txt"), "w", encoding="utf-8").write("".join(k + "\n" for k in vocab))
    vec = lambda texts: np.array([text_to_vector(t, ids, len(vocab)) for t in texts])

    reg = keras.regularizers.l2(1e-5)
    model = keras.Sequential([
        keras.layers.Input(shape=(len(vocab),)),
        keras.layers.Dropout(0.2),
        keras.layers.Dense(32, activation="relu", kernel_regularizer=reg),
        keras.layers.Dropout(0.4),
        keras.layers.Dense(1, activation="sigmoid"),
    ])
    model.compile(optimizer=keras.optimizers.Adam(1e-3), loss="binary_crossentropy")
    model.fit(vec([t for t, _, _ in train]), np.array([y for _, y, _ in train], dtype=np.float32),
              sample_weight=np.array([w for _, _, w in train], dtype=np.float32), epochs=6, batch_size=64, verbose=0)

    def rate(texts):
        return round(float(np.mean(model.predict(vec(texts), verbose=0).flatten() >= 0.85)), 4)
    report = {
        "model_version": "3.0.0",
        "threshold": 0.85,
        "unseen_scams_caught": [rate(scam_test), len(scam_test)],
        "unseen_chats_wrongly_flagged": [rate(chat_b), len(chat_b)],
        "unseen_genuine_notices_wrongly_flagged": [rate(bank_messages.fill(bank_messages.TEST, 600, 2)), 600],
    }
    print(report)
    json.dump(report, open(os.path.join(assets, "ai_evaluation_report.json"), "w"), indent=2)
    open(os.path.join(assets, "scam_text_classifier.tflite"), "wb").write(tf.lite.TFLiteConverter.from_keras_model(model).convert())


if __name__ == "__main__":
    import sys
    train_and_export(sys.argv[1])
