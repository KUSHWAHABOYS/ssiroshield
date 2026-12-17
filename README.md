# Nexus Shield AI

Android app (8.0+) that warns about scam messages, fake links and risky apps in India. Everything is checked on the phone.

## What it does
- **Link Scanner**: look-alike names, hidden real addresses (`sbi.co.in@evil.com`), IP links, and a list of about 393,000 known phishing sites.
- **Message Scanner**: Hindi, English and Hinglish scam rules, with a small on-device AI model as a second opinion.
- **App & APK Scanner**: compares apps with known malware and spyware, opens the APK to look for OTP-stealing code and hidden apps, spots fake bank apps, and weighs permissions. It also checks an APK file before it is installed.
- **App guard**: checks each newly installed app by itself and warns about dangerous ones.
- **Phishing Firewall**: a local VPN that filters DNS lookups only. Web traffic never passes through it.
- **Message alerts**: optional notification access for WhatsApp, SMS and Telegram.
- **Privacy Check** and **1930 emergency help**.

## Limits
- It cannot catch every fraud or all malware. The malware list holds a few thousand public research records, so keep Google Play Protect on.
- The AI model was trained on a small set of hand-written messages. `ai_evaluation_report.json` covers only 27 unseen samples.
- The firewall does nothing while Private DNS is set to a fixed provider.

## Build
GitHub Actions (`.github/workflows/build.yml`) runs the unit tests, builds the APKs and tests them on an emulator.
Locally: `gradle assembleRelease`, then sign with your own key. Keep the key safe: updates need the same one.

## Data
- `scripts/build_threat_list.py` builds `threat_domains.bin` from [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) (MIT).
- `scripts/build_malware_list.py` builds `malware.tsv` from [ESET malware-ioc](https://github.com/eset/malware-ioc) (BSD-2-Clause) and [Echap stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) (CC-BY 4.0). A weekly workflow refreshes it.
- `scripts/train_ai_engine.py` trains the message model and writes `vocab.txt`.
