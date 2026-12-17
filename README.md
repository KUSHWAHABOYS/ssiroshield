# Nexus Shield AI

Android app (8.0+) that warns about scam messages, fake links and risky apps in India. Everything is checked on the phone.

## What it does
- **Message Scanner and alerts**: Hindi, English and Hinglish scam rules plus a small on-device AI model. With notification access it warns about WhatsApp, SMS and Telegram scams, and can hide their notifications.
- **Link Scanner**: on-phone rules, a list of about 393,000 phishing sites, and a live question to Quad9 and Cloudflare Security. Short links are followed first.
- **Firewall**: a local VPN that filters DNS lookups in every app: phishing sites, about 90,000 ad and tracker sites, and whatever Quad9 or Cloudflare block at that moment. Lookups are encrypted when the network allows it.
- **App & APK Scanner and guard**: known malware and spyware, OTP-stealing code, hidden apps, fake bank apps and risky permissions. New installs are checked automatically.
- **Privacy Check** and **1930 emergency help**.

## Measured on messages the model never saw (December 2026)
| Messages | Flagged |
|---|---|
| Reported bank scams naming Indian brands | about 90% |
| Other reported scams in English | about 45 to 65% |
| Genuine Hindi messages | about 1% |
| Genuine Hinglish and English messages from India | about 1.3% |
| Genuine bank notices (templates) | 0% |

Scam groups were split so that copies of one scam are never in both training and testing. Scam reports: Smishing-Dataset-IMC25 (CC-BY 4.0).
On 17 December 2026 the link scanner flagged 275 of 297 working links from that day's OpenPhish feed, and 7 of 500 popular sites. Cloudflare may use the same feed, so expect less on links nobody has reported yet.
`LiveMeasurementTest` measures the link scanner on that day's phishing links in every build.

## Limits
- It cannot catch every fraud or all malware. Keep Google Play Protect on.
- It cannot delete or block messages inside WhatsApp, or ads that come from the same servers as the content, such as YouTube's.
- The firewall does nothing while Private DNS is set to a fixed provider.

## Build
GitHub Actions (`.github/workflows/build.yml`) runs the unit tests, builds the APKs and tests them on an emulator.
Locally: `gradle assembleRelease`, then sign with your own key. Keep the key safe: updates need the same one.

## Data
- `scripts/build_threat_list.py` builds `threat_domains.bin` from [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) (MIT), `ads.bin` from [StevenBlack/hosts](https://github.com/StevenBlack/hosts) (MIT) and `popular.bin` from the [CrUX top lists](https://github.com/zakird/crux-top-lists) (CC-BY-SA 4.0).
- `scripts/build_malware_list.py` builds `malware.tsv` from [ESET malware-ioc](https://github.com/eset/malware-ioc) (BSD-2-Clause) and [Echap stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) (CC-BY 4.0). A weekly workflow refreshes it.
- `scripts/train_ai_engine.py` trains the message model and writes `vocab.txt`.
