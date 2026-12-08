# QR Shield

## Problem Statement
QR codes are everywhere—from cafe tables and parking meters to peer-to-peer payments—yet users cannot inspect what a QR code actually does before acting on it. Attackers exploit this blind spot for QR phishing ("quishing"), UPI receive-money payment scams, and rogue/evil-twin Wi-Fi hotspots.

## Solution Overview
**QR Shield** scans any QR code via the live camera or gallery image import, classifies it into `PAYMENT`, `WIFI`, or `OTHER`, runs an on-device rule-based threat analyzer, and presents a **Safety Scorecard** before any action is allowed. A one-tap **Family Mode** translates the technical scorecard into a single Green, Yellow, or Red plain-language verdict with Text-to-Speech readout for non-technical users.

## Category Features
- **Payment QR (`upi://pay?...`)**: Extracts `pa`, `pn`, `am`, `cu`, `tn`, `mc`, and extra parameters; always displays the educational warning that scanning a QR is only for *sending* money; flags unexpected pre-filled amounts, payee name vs. UPI ID mismatches, unknown PSP handles, missing payee names, malformed parameters, high amounts, and reward/urgency lure keywords.
- **Wi-Fi QR (`WIFI:T:...;S:...;P:...;H:...;;`)**: Extracts SSID, security type (`WPA/WPA2/WPA3/WEP/nopass`), password presence, and hidden flag; flags open/WEP networks, hidden SSIDs, brand mimicry, and suspicious characters; evaluates `WifiManager` RSSI signal strength (`Excellent`, `Good`, `Fair`, `Weak`, `Not in range`), evil-twin multi-BSSID security conflicts, and QR-vs-scan security downgrades while handling API 33+ `NEARBY_WIFI_DEVICES` / `ACCESS_FINE_LOCATION` permissions and scan throttling gracefully.
- **Other QR (URLs & Generic)**: Evaluates 12 URL rules (URL shorteners, HTTP cleartext, raw IP hosts, punycode/homographs, risky TLDs, excessive subdomains, brand typosquatting, phishing keywords, long/encoded URLs, `@` authority masking, open-redirect parameters, and direct `.apk`/executable downloads) plus SMS/Phone/Email/vCard/Geo/Plain Text inspection.
- **Strict Action Gating**: Enforced in `DetermineActionAvailabilityUseCase` (`< 50%` enabled, `>= 50%` disabled and blocked).

## Architecture
```mermaid
flowchart LR
    UI["Compose UI (Scanner, Scorecard, Family Mode, History, Settings)"] --> VM["ViewModels (StateFlow + Events + Channel Effects)"]
    VM --> UC["Domain UseCases (Classify, Analyze*, CalculateScore, DetermineActionAvailability)"]
    UC --> Strat["QrAnalyzer & ThreatRule Strategy Engine"]
    VM --> Repo["Repository Interfaces"]
    Repo --> Room["Room ScanHistoryDatabase"]
    Repo --> DS["DataStore Preferences"]
    Repo --> Wifi["WifiManager Inspector"]
    Repo --> ML["CameraX + ML Kit Barcode Decoder"]
```

## Tech Stack & Rationale
- **Kotlin + Jetpack Compose (Material 3)**: Declarative, accessible UI with animated gauges, custom theme, and TalkBack semantics.
- **Clean Architecture + Hilt + Coroutines/Flow**: Pure Kotlin domain layer isolated from Android APIs for deterministic unit testing.
- **CameraX + ML Kit Barcode Scanning**: Unified on-device decoding pipeline shared by live camera frames and gallery imports.
- **Room + Preferences DataStore**: Offline-first history and settings persistence with backup disabled for sensitive records.

## Setup & Run Steps
1. Open `/android` in Android Studio Ladybug or newer (JDK 17, Android SDK 35).
2. Sync Gradle using the version catalog (`gradle/libs.versions.toml`).
3. Run the `:app` configuration on an Android API 26+ device or emulator.

## Testing Steps
- **Unit tests**: `./gradlew testDebugUnitTest` (covers classification, UPI/Wi-Fi parsing, every `ThreatRule`, threshold boundaries `49%/50%/51%`, action gating, Family Mode mapping, and `ScannerViewModel`).
- **Compose UI tests**: `./gradlew connectedDebugAndroidTest` (`ScorecardActionGatingTest`).

## Security & Privacy Notes
- **100% On-Device by Default**: Zero scanned QR payloads leave the phone.
- **Minimal Permissions**: `CAMERA` requested on scan; Wi-Fi/Location requested only when inspecting Wi-Fi QRs.
- **Hardened Manifest**: `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`, and `data_extraction_rules.xml` excluding Room & DataStore.

## Limitations & Roadmap
- **Limitations**: Browsers/emulators cannot read live physical Wi-Fi radio frames (`WifiManager` returns empty scan lists on emulators).
- **Roadmap**: Optional local Safe Browsing hash-prefix cache, QR code creator sanity check, and Wear OS companion alert card.

## How QR Shield Maps to the Judging Criteria
1. **Problem Statement Alignment**: Every screen directly answers "Is this QR safe?" before the user acts.
2. **Code Quality**: Strict Clean Architecture, Strategy + Open/Closed `ThreatRule`s, zero `!!`, `allWarningsAsErrors = true`, centralized `RiskThresholds`.
3. **UX & Accessibility**: Contrast-safe editorial pastel + dark theme, icons paired with text, 48dp+ touch targets, Family Mode with Text-to-Speech.
4. **Security**: Offline-first, input sanitization, no auto-open, domain-enforced `< 50%` action gate.
5. **Testing**: Unit tests across every rule and threshold boundary plus Compose UI action-gating verification.
