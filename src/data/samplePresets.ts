import { WifiEnvironmentScan } from '../domain/models';

export interface SampleQrPreset {
  id: string;
  title: string;
  subtitle: string;
  categoryLabel: 'Payment' | 'Wi-Fi' | 'Link';
  verdictHint: 'Low Risk' | 'Suspicious' | 'Dangerous';
  cardTint: 'lilac' | 'yellow' | 'pink' | 'mint' | 'blue';
  payload: string;
  wifiEnvironment?: WifiEnvironmentScan;
}

export const SAMPLE_PRESETS: SampleQrPreset[] = [
  {
    id: 'safe-upi',
    title: 'Coffee Shop UPI',
    subtitle: 'Verified handle & matching merchant name',
    categoryLabel: 'Payment',
    verdictHint: 'Low Risk',
    cardTint: 'mint',
    payload: 'upi://pay?pa=bluebottle@okicici&pn=Blue%20Bottle%20Coffee&am=180&cu=INR&tn=Latte%20Order&mc=5814',
  },
  {
    id: 'scam-upi',
    title: 'Refund Scam UPI',
    subtitle: 'Reward lure claiming you will receive cash',
    categoryLabel: 'Payment',
    verdictHint: 'Dangerous',
    cardTint: 'pink',
    payload: 'upi://pay?pa=fastcash991@unknownpsp&pn=Instant%20Prize%20Desk&am=14999&cu=INR&tn=Urgent%20claim%20reward%20cashback%20now',
  },
  {
    id: 'safe-wifi',
    title: 'Studio WPA3 Wi-Fi',
    subtitle: 'Strong encryption & normal signal nearby',
    categoryLabel: 'Wi-Fi',
    verdictHint: 'Low Risk',
    cardTint: 'blue',
    payload: 'WIFI:T:WPA3;S:KotoDesignStudio;P:Studio2026Secure!;H:false;;',
    wifiEnvironment: {
      rssiDbm: -52,
      signalRating: 'EXCELLENT',
      nearbySecurityMismatch: false,
      evilTwinDetected: false,
      permissionGranted: true,
      note: 'Simulated nearby Wi-Fi scan: WPA3-SAE verified on single BSSID (-52 dBm).',
    },
  },
  {
    id: 'evil-wifi',
    title: 'Rogue Airport Wi-Fi',
    subtitle: 'Open network + evil-twin BSSID conflict',
    categoryLabel: 'Wi-Fi',
    verdictHint: 'Dangerous',
    cardTint: 'yellow',
    payload: 'WIFI:T:nopass;S:Airport_Free_Guest;P:;H:false;;',
    wifiEnvironment: {
      rssiDbm: -41,
      signalRating: 'EXCELLENT',
      nearbySecurityMismatch: false,
      evilTwinDetected: true,
      permissionGranted: true,
      note: 'Simulated nearby Wi-Fi scan: 2 BSSIDs found for Airport_Free_Guest with mismatched security.',
    },
  },
  {
    id: 'github-url',
    title: 'GitHub Repository Link',
    subtitle: 'Shared code host flagged for unverified author',
    categoryLabel: 'Link',
    verdictHint: 'Low Risk',
    cardTint: 'lilac',
    payload: 'https://github.com/vinitgadiya19-lang/Qr-Scan',
  },
  {
    id: 'phish-url',
    title: 'KYC Phishing APK',
    subtitle: 'Lookalike bank domain + direct APK download',
    categoryLabel: 'Link',
    verdictHint: 'Dangerous',
    cardTint: 'pink',
    payload: 'http://hdfcbank-kyc.verify-update.xyz/portal/app-update.apk?redirect=https://evil.tk',
  },
];
