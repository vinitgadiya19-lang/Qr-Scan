# QR Shield

**QR Shield** is an offline-first QR phishing, payment scam, and rogue Wi-Fi detector built as a React + TypeScript web app. It inspects every scanned, uploaded, or pasted QR payload locally in the browser and presents a clear Safety Scorecard **before** you act on it.

---

## What It Does
Attackers regularly abuse QR codes for phishing links ("quishing"), UPI receive-money payment scams, and rogue Wi-Fi hotspots. QR Shield decodes the QR payload on-device, classifies it into one of three categories, evaluates rule-based security checks, explains why the code scored the way it did, and gates risky actions automatically.

## Three QR Categories
1. **Payment (`PAYMENT` — `upi://pay?...`)**
   - Parses payee UPI ID (`pa`), payee name (`pn`), amount (`am`), currency (`cu`), note (`tn`), merchant code (`mc`), and extra parameters.
   - Always displays the reminder that scanning a QR code is **only for sending money**—never for receiving money.
   - Flags malformed parameters, missing payee names, unrecognized UPI handles, name-vs-ID mismatches, pre-filled or unusually high amounts, and reward/urgency lure words.
2. **Wi-Fi (`WIFI` — `WIFI:T:...;S:...;P:...;H:...;;`)**
   - Parses SSID, security standard (`WPA`, `WPA2`, `WPA3`, `WEP`, `nopass`), password presence, and hidden SSID flag.
   - Flags open unencrypted networks, outdated WEP encryption, hidden SSIDs, public hotspot mimicry (e.g., `Airport_Free_Guest`), and invisible/homograph SSID characters.
   - Supports simulated nearby Wi-Fi inspection (`EXCELLENT`, `WEAK`, `NOT_IN_RANGE`, security downgrade mismatch, and evil-twin BSSID conflicts) directly on the scorecard.
3. **Other (`OTHER` — URLs & Generic Payloads)**
   - Runs 13 rule checks on URLs: shared user-content platforms (GitHub, Google Drive, Google Forms, Vercel, Netlify, etc.), URL shorteners (`bit.ly`, `tinyurl.com`, etc.), unencrypted HTTP, raw IP hosts, Punycode/homograph domains, high-abuse TLDs, deep subdomain chains, brand lookalikes (typosquatting), phishing keywords, long/encoded URLs, `@` authority masking, open-redirect query parameters, and direct executable downloads (`.apk`, `.exe`, `.dmg`, etc.).
   - Parses non-URL payloads (SMS, Phone, Email, vCard, Geo, Plain Text) and flags suspicious SMS commands or embedded URLs.

## Family Mode
A one-tap **Family Mode** toggle translates the technical scorecard into a single color-coded, plain-language card with browser Text-to-Speech readout:
- **Green (`LOW_RISK`)**: No warning signs found (still reminds the user to stay alert).
- **Yellow (`SUSPICIOUS`)**: Be careful — check with someone you trust first.
- **Red (`DANGEROUS`)**: Stop — do not pay, connect, or open.

## Safety Scorecard & The 50% Rule
Every scan renders a **Safety Scorecard** with:
- **Threat Score Gauge** clamped to `5%–100%` (never `0%`, so no scan gives a false 100% guarantee).
- **Risk Tiers**: `LOW RISK (5–24%)`, `SUSPICIOUS (25–49%)`, and `DANGEROUS (50–100%)`.
- **Why This Scan Scored This Way**: A plain-language Threat Context summary, expandable per-rule check status (`Failed`, `Warning`, `Passed`), and actionable security advice tailored to the findings and scan source (`CAMERA`, `UPLOAD`, or `SAMPLE`).
- **Strict 50% Action Gate**: Enforced by a single domain policy (`isScoreBlocked` / `determineActionAvailability`). Any scan scoring **50% or higher** disables and locks the action button (`Proceed to pay`, `Connect`, or `Open link`).

## Tech Stack
- **UI**: React 19, TypeScript, Tailwind CSS v4, Lucide React
- **QR Decoding & Previews**: `jsqr` (camera frames & uploaded images), `qrcode` (preset previews)
- **Build & Dev Tooling**: Vite 8, `tsx` (Node test runner)
- **Persistence**: Browser `localStorage` for offline scan history and preferences

## Run Locally
```bash
npm install
npm run dev
```
The app runs at `http://localhost:3000`.

## Run Tests, Type-Check & Build
```bash
npm test          # Runs domain and rule-engine unit tests
npm run lint      # Runs TypeScript type-checking (tsc --noEmit)
npm run build     # Builds production bundle into dist/
```

## Project Structure
```text
src/
├── App.tsx                             # Top-level tabs (Scanner, History, Settings) and state
├── components/
│   ├── FamilyModeCard.tsx              # Simplified Green/Yellow/Red verdict card + TTS
│   ├── HistoryPanel.tsx                # Searchable local scan history view
│   ├── OnboardingBanner.tsx            # Dismissible quick-start guide
│   ├── SafetyScorecard.tsx             # Threat gauge, Threat Context, checks list & gated action
│   ├── ScannerPanel.tsx                # Camera viewfinder, image upload, manual input & presets
│   ├── SettingsPanel.tsx               # Theme, Family Mode default, haptics & retention settings
│   └── ThreatScoreGauge.tsx            # Animated radial score gauge
├── data/
│   ├── qrDecoder.ts                    # jsQR & QRCode canvas helpers
│   ├── samplePresets.ts                # Built-in Payment, Wi-Fi, and URL demo payloads
│   └── storage.ts                      # localStorage persistence, legacy migration & haptics
├── domain/
│   ├── __tests__/qrShield.test.ts      # Unit tests for scoring, rules, gating & Family Mode
│   ├── analyzers/
│   │   ├── paymentAnalyzer.ts          # UPI QR parser and rules
│   │   ├── urlAndOtherAnalyzer.ts      # 13 URL rules + generic payload rules
│   │   ├── userContentPlatforms.ts     # Domain matcher for user-published platforms
│   │   └── wifiAnalyzer.ts             # Wi-Fi QR parser and security rules
│   ├── analyzeQr.ts                    # Main scan analysis orchestrator
│   ├── constants.ts                    # Single source of truth for thresholds, weights & lists
│   ├── models.ts                       # Domain TypeScript types and interfaces
│   └── useCases.ts                     # Classification, scoring, 50% gate, context & Family Mode
└── hooks/
    └── useQrCameraScanner.ts           # Camera MediaStream lifecycle & frame QR decode hook
```

## Limitations
- **No tool can guarantee a link is safe**: Rule-based inspection catches known phishing patterns, deceptive URLs, and risky parameters, not every brand-new malicious domain or page content hosted behind an otherwise clean URL.
- **Browser Wi-Fi restrictions**: Web browsers cannot read nearby Wi-Fi radio frames (`SSID` beacons, RSSI signal strength, or BSSID security conflicts); the Wi-Fi scorecard provides interactive simulation presets to demonstrate nearby radio checks.
- **No external reputation lookups**: By design, QR Shield runs offline on-device and does not send scanned QR payloads to third-party URL reputation APIs.
