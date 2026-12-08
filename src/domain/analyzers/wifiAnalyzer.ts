import { PenaltyWeights, WIFI_PUBLIC_BRAND_PATTERNS } from '../constants';
import {
  RuleResult,
  ThreatFinding,
  ThreatRule,
  WifiEnvironmentScan,
  WifiQrData,
  WifiSecurityType,
} from '../models';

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

function findingToStatus(finding: ThreatFinding): RuleResult['status'] {
  return finding.severity === 'CRITICAL' || finding.severity === 'HIGH' ? 'FAILED' : 'WARNING';
}

const OpenWifiRule: ThreatRule<WifiQrData> = {
  id: 'wifi_open_network',
  ruleName: 'Network password protection',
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
      points: PenaltyWeights.WIFI_OPEN_NETWORK,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `"${data.ssid ?? 'Unknown'}" has no password (${data.securityType})`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `network requires a password with ${data.securityType} security`,
      penalty: 0,
    };
  },
};

const WeakWepSecurityRule: ThreatRule<WifiQrData> = {
  id: 'wifi_weak_wep',
  ruleName: 'Encryption standard',
  evaluate(data) {
    if (data.securityType !== 'WEP') return null;
    return {
      id: 'wifi_weak_wep',
      title: 'Outdated and broken WEP security',
      explanation:
        'WEP encryption can be cracked in minutes with free tools. Modern networks should use WPA2 or WPA3.',
      severity: 'HIGH',
      points: PenaltyWeights.WIFI_WEAK_WEP,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: 'WEP encryption is outdated and easily broken',
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `${data.securityType} does not use broken WEP encryption`,
      penalty: 0,
    };
  },
};

const HiddenSsidRule: ThreatRule<WifiQrData> = {
  id: 'wifi_hidden_ssid',
  ruleName: 'SSID broadcast check',
  evaluate(data) {
    if (!data.isHidden) return null;
    return {
      id: 'wifi_hidden_ssid',
      title: 'Hidden Wi-Fi network name (SSID)',
      explanation:
        'Hidden networks force your device to broadcast connection probes and are frequently used to conceal rogue access points.',
      severity: 'MEDIUM',
      points: PenaltyWeights.WIFI_HIDDEN_SSID,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: 'network hides its SSID from normal Wi-Fi scans',
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `"${data.ssid ?? 'Unknown'}" is a standard visible network`,
      penalty: 0,
    };
  },
};

const BrandMimicrySsidRule: ThreatRule<WifiQrData> = {
  id: 'wifi_brand_mimicry',
  ruleName: 'Public hotspot mimicry',
  evaluate(data) {
    if (!data.ssid) return null;
    const normalized = data.ssid.toLowerCase();
    const matched = WIFI_PUBLIC_BRAND_PATTERNS.find((pattern) => normalized.includes(pattern));
    if (!matched) return null;
    return {
      id: 'wifi_brand_mimicry',
      title: 'Public or brand-mimicking Wi-Fi name',
      explanation: `The network name "${data.ssid}" resembles a generic public or brand hotspot. Attackers often set up fake hotspots with trusted names to capture logins.`,
      severity: 'MEDIUM',
      points: PenaltyWeights.WIFI_BRAND_MIMICRY,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `"${data.ssid}" mimics a generic public or brand hotspot name`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `"${data.ssid ?? 'Unknown'}" does not mimic common public lure names`,
      penalty: 0,
    };
  },
};

const SuspiciousSsidCharsRule: ThreatRule<WifiQrData> = {
  id: 'wifi_suspicious_chars',
  ruleName: 'SSID character check',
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
      points: PenaltyWeights.WIFI_SUSPICIOUS_CHARS,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: 'SSID contains hidden or non-standard characters',
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `no invisible or homoglyph characters found in "${data.ssid ?? ''}"`,
      penalty: 0,
    };
  },
};

const EvilTwinRule: ThreatRule<WifiQrData> = {
  id: 'wifi_evil_twin',
  ruleName: 'Evil-twin check',
  evaluate(_data, context) {
    if (!context?.evilTwinDetected) return null;
    return {
      id: 'wifi_evil_twin',
      title: 'Potential Evil-Twin access point detected',
      explanation:
        'Multiple access points nearby broadcast this exact network name with conflicting security settings — a classic Evil-Twin attack signature.',
      severity: 'CRITICAL',
      points: PenaltyWeights.WIFI_EVIL_TWIN,
    };
  },
  describeCheck(_data, finding, context) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: 'multiple nearby access points broadcast conflicting security for this SSID',
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: context?.permissionGranted
        ? 'no conflicting BSSID security profiles observed'
        : 'no evil-twin pattern flagged (live radio scan unavailable)',
      penalty: 0,
    };
  },
};

const SecurityDowngradeRule: ThreatRule<WifiQrData> = {
  id: 'wifi_security_mismatch',
  ruleName: 'Security downgrade check',
  evaluate(data, context) {
    if (!context?.nearbySecurityMismatch) return null;
    return {
      id: 'wifi_security_mismatch',
      title: 'QR security contradicts nearby Wi-Fi scan',
      explanation: `The QR claims ${data.securityType} security, but the matching nearby network is broadcasting as Open/unsecured.`,
      severity: 'CRITICAL',
      points: PenaltyWeights.WIFI_SECURITY_MISMATCH,
    };
  },
  describeCheck(data, finding, context) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `QR claims ${data.securityType} but nearby hotspot is Open`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: context?.permissionGranted
        ? `nearby scan security matches ${data.securityType}`
        : 'no QR-vs-radio security mismatch flagged',
      penalty: 0,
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
      ? 'Web browsers restrict direct nearby Wi-Fi radio scanning. Use the simulation options below to test signal strength, security mismatch, and evil-twin spoofing.'
      : 'No valid SSID found to inspect.',
  };
}

export function analyzeWifiQr(
  rawInput: string,
  environment?: WifiEnvironmentScan,
): {
  parsed: WifiQrData;
  findings: ThreatFinding[];
  ruleResults: RuleResult[];
  summary: string;
  wifiEnvironment: WifiEnvironmentScan;
} {
  const parsed = parseWifiQr(rawInput);
  const env = environment ?? defaultBrowserWifiEnvironment(parsed.ssid);
  const findings: ThreatFinding[] = [];
  const ruleResults: RuleResult[] = [];

  for (const rule of WIFI_RULES) {
    const finding = rule.evaluate(parsed, env);
    if (finding) findings.push(finding);
    ruleResults.push(rule.describeCheck(parsed, finding, env));
  }

  const summary = `Wi-Fi "${parsed.ssid ?? 'Unknown'}" · ${parsed.securityType}`;
  return { parsed, findings, ruleResults, summary, wifiEnvironment: env };
}
