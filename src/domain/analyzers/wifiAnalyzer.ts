import {
  ThreatFinding,
  ThreatRule,
  WifiEnvironmentScan,
  WifiQrData,
  WifiSecurityType,
} from '../models';

const BRAND_PUBLIC_PATTERNS = [
  'free_wifi',
  'free wifi',
  'airport_free',
  'airport free',
  'starbucks_guest',
  'starbucks',
  'hotel_free',
  'public_wifi',
  'guest_free',
  'mcdonalds',
  'railway_free',
  'metro_wifi',
];

export function parseWifiQr(rawInput: string): WifiQrData {
  const trimmed = rawInput.trim();
  const body = trimmed.replace(/^wifi:/i, '').replace(/;;$/, '');
  const fields = splitWifiFields(body);

  const rawType = (fields['T'] ?? '').trim().toUpperCase();
  const ssid = fields['S'] !== undefined ? fields['S'] : null;
  const password = fields['P'] ?? '';
  const hiddenRaw = (fields['H'] ?? '').trim().toLowerCase();

  let securityType: WifiSecurityType = 'UNKNOWN';
  if (rawType === 'WPA' || rawType === 'WPA2' || rawType === 'WPA3' || rawType === 'WEP') {
    securityType = rawType;
  } else if (rawType === 'NOPASS' || rawType === '') {
    securityType = 'NOPASS';
  } else if (rawType.includes('WPA')) {
    securityType = 'WPA2';
  }

  const isHidden = hiddenRaw === 'true' || hiddenRaw === '1';
  const hasPassword = password.length > 0;
  const isMalformed = !ssid || ssid.trim().length === 0;

  return {
    kind: 'WIFI',
    raw: trimmed,
    ssid,
    securityType,
    hasPassword,
    isHidden,
    isMalformed,
  };
}

function splitWifiFields(body: string): Record<string, string> {
  const result: Record<string, string> = {};
  let current = '';
  let escaped = false;
  const tokens: string[] = [];

  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (escaped) {
      current += ch;
      escaped = false;
    } else if (ch === '\\') {
      escaped = true;
    } else if (ch === ';') {
      if (current.length > 0) tokens.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.length > 0) tokens.push(current);

  for (const token of tokens) {
    const colonIdx = token.indexOf(':');
    if (colonIdx > 0) {
      const key = token.slice(0, colonIdx).trim().toUpperCase();
      const val = token.slice(colonIdx + 1);
      result[key] = val;
    }
  }
  return result;
}

const OpenWifiRule: ThreatRule<WifiQrData> = {
  id: 'wifi_open_network',
  evaluate(data) {
    if (data.securityType !== 'NOPASS' && data.hasPassword) return null;
    if (data.securityType === 'WPA' || data.securityType === 'WPA2' || data.securityType === 'WPA3') {
      if (data.hasPassword) return null;
    }
    return {
      id: 'wifi_open_network',
      title: 'Open unencrypted Wi-Fi network',
      explanation:
        'This network has no password protection. Anyone nearby can intercept unencrypted traffic or monitor which websites you visit.',
      severity: 'HIGH',
      points: 45,
    };
  },
};

const WeakWepSecurityRule: ThreatRule<WifiQrData> = {
  id: 'wifi_weak_wep',
  evaluate(data) {
    if (data.securityType !== 'WEP') return null;
    return {
      id: 'wifi_weak_wep',
      title: 'Outdated and broken WEP security',
      explanation:
        'WEP encryption can be cracked in minutes with free tools. Modern networks should use WPA2 or WPA3.',
      severity: 'HIGH',
      points: 40,
    };
  },
};

const HiddenSsidRule: ThreatRule<WifiQrData> = {
  id: 'wifi_hidden_ssid',
  evaluate(data) {
    if (!data.isHidden) return null;
    return {
      id: 'wifi_hidden_ssid',
      title: 'Hidden Wi-Fi network name (SSID)',
      explanation:
        'Hidden networks force your device to broadcast connection probes and are frequently used to conceal rogue access points.',
      severity: 'MEDIUM',
      points: 18,
    };
  },
};

const BrandMimicrySsidRule: ThreatRule<WifiQrData> = {
  id: 'wifi_brand_mimicry',
  evaluate(data) {
    if (!data.ssid) return null;
    const normalized = data.ssid.toLowerCase();
    const matched = BRAND_PUBLIC_PATTERNS.find((pattern) => normalized.includes(pattern));
    if (!matched) return null;
    return {
      id: 'wifi_brand_mimicry',
      title: 'Public or brand-mimicking Wi-Fi name',
      explanation: `The network name "${data.ssid}" resembles a generic public or brand hotspot. Attackers often set up fake hotspots with trusted names to capture logins.`,
      severity: 'MEDIUM',
      points: 25,
    };
  },
};

const SuspiciousSsidCharsRule: ThreatRule<WifiQrData> = {
  id: 'wifi_suspicious_chars',
  evaluate(data) {
    if (!data.ssid) return null;
    const hasWeirdChars =
      /[\u0000-\u001F\u007F\u200B-\u200D\uFEFF]/.test(data.ssid) ||
      data.ssid !== data.ssid.trim() ||
      /[^\x20-\x7E]/.test(data.ssid);
    if (!hasWeirdChars) return null;
    return {
      id: 'wifi_suspicious_chars',
      title: 'Suspicious or invisible characters in network name',
      explanation:
        'This Wi-Fi name contains hidden whitespace or non-standard characters that can disguise a fake hotspot as a legitimate one.',
      severity: 'MEDIUM',
      points: 22,
    };
  },
};

const EvilTwinRule: ThreatRule<WifiQrData> = {
  id: 'wifi_evil_twin',
  evaluate(_data, context) {
    if (!context?.evilTwinDetected) return null;
    return {
      id: 'wifi_evil_twin',
      title: 'Potential Evil-Twin access point detected',
      explanation:
        'Multiple access points nearby broadcast this exact network name with conflicting security settings — a classic Evil-Twin attack signature.',
      severity: 'CRITICAL',
      points: 55,
    };
  },
};

const SecurityDowngradeRule: ThreatRule<WifiQrData> = {
  id: 'wifi_security_mismatch',
  evaluate(data, context) {
    if (!context?.nearbySecurityMismatch) return null;
    return {
      id: 'wifi_security_mismatch',
      title: 'QR security contradicts nearby Wi-Fi scan',
      explanation: `The QR claims ${data.securityType} security, but the matching nearby network is broadcasting as Open/unsecured.`,
      severity: 'CRITICAL',
      points: 55,
    };
  },
};

export const WIFI_RULES: ThreatRule<WifiQrData>[] = [
  OpenWifiRule,
  WeakWepSecurityRule,
  HiddenSsidRule,
  BrandMimicrySsidRule,
  SuspiciousSsidCharsRule,
  EvilTwinRule,
  SecurityDowngradeRule,
];

export function defaultBrowserWifiEnvironment(ssid: string | null): WifiEnvironmentScan {
  return {
    rssiDbm: null,
    signalRating: 'UNAVAILABLE',
    nearbySecurityMismatch: false,
    evilTwinDetected: false,
    permissionGranted: false,
    note: ssid
      ? 'Web browsers restrict direct nearby Wi-Fi radio scanning. On Android, QR Shield reads WifiManager RSSI and checks BSSIDs for evil-twin spoofing.'
      : 'No valid SSID found to inspect.',
  };
}

export function analyzeWifiQr(
  rawInput: string,
  environment?: WifiEnvironmentScan,
): {
  parsed: WifiQrData;
  findings: ThreatFinding[];
  summary: string;
  wifiEnvironment: WifiEnvironmentScan;
} {
  const parsed = parseWifiQr(rawInput);
  const env = environment ?? defaultBrowserWifiEnvironment(parsed.ssid);
  const findings = WIFI_RULES.map((rule) => rule.evaluate(parsed, env)).filter(
    (finding): finding is ThreatFinding => finding !== null,
  );
  const summary = `Wi-Fi "${parsed.ssid ?? 'Unknown'}" · ${parsed.securityType}`;
  return { parsed, findings, summary, wifiEnvironment: env };
}
