import {
  GenericQrData,
  GenericSubtype,
  ThreatFinding,
  ThreatRule,
  UrlQrData,
} from '../models';

const SHORTENER_DOMAINS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'rb.gy',
  'is.gd',
  'cutt.ly',
  'ow.ly',
  'shorturl.at',
  'rebrand.ly',
  'tiny.cc',
  'bl.ink',
  'buff.ly',
]);

const SUSPICIOUS_TLDS = new Set([
  'xyz',
  'top',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'zip',
  'mov',
  'click',
  'loan',
  'work',
  'support',
  'cam',
  'cfd',
  'sbs',
  'buzz',
]);

const TRUSTED_BRANDS = [
  'google',
  'paypal',
  'amazon',
  'microsoft',
  'apple',
  'netflix',
  'instagram',
  'facebook',
  'whatsapp',
  'hdfcbank',
  'icicibank',
  'sbi',
  'paytm',
  'phonepe',
];

const PHISHING_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'update',
  'secure',
  'bank',
  'reward',
  'kyc',
  'wallet',
  'suspend',
  'confirm',
  'prize',
  'refund',
  'claim',
  'account',
];

const OPEN_REDIRECT_KEYS = new Set([
  'redirect',
  'redirect_uri',
  'redirect_url',
  'next',
  'url',
  'return',
  'returnurl',
  'dest',
  'destination',
  'goto',
  'continue',
]);

const EXECUTABLE_EXTENSIONS = [
  '.apk',
  '.exe',
  '.bat',
  '.msi',
  '.dmg',
  '.scr',
  '.sh',
  '.vbs',
  '.jar',
];

export function isUrlLike(rawInput: string): boolean {
  const trimmed = rawInput.trim();
  if (/^https?:\/\//i.test(trimmed)) return true;
  if (/^www\.[a-z0-9\-]+\.[a-z]{2,}/i.test(trimmed)) return true;
  return false;
}

export function parseUrlQr(rawInput: string): UrlQrData {
  const trimmed = rawInput.trim();
  const normalizedUrl = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(normalizedUrl);
    const queryParams: Record<string, string> = {};
    parsed.searchParams.forEach((value, key) => {
      queryParams[key] = value;
    });
    return {
      kind: 'URL',
      raw: trimmed,
      normalizedUrl: parsed.toString(),
      protocol: parsed.protocol.replace(':', '').toLowerCase(),
      host: parsed.hostname.toLowerCase(),
      pathname: parsed.pathname,
      queryParams,
    };
  } catch {
    return {
      kind: 'URL',
      raw: trimmed,
      normalizedUrl: trimmed,
      protocol: /^http:/i.test(trimmed) ? 'http' : 'https',
      host: trimmed.split('/')[0]?.toLowerCase() ?? trimmed,
      pathname: '/',
      queryParams: {},
    };
  }
}

export function parseGenericQr(rawInput: string): GenericQrData {
  const trimmed = rawInput.trim();
  const lower = trimmed.toLowerCase();
  let subtype: GenericSubtype = 'TEXT';
  const fields: Record<string, string> = {};

  if (lower.startsWith('smsto:') || lower.startsWith('sms:')) {
    subtype = 'SMS';
    const body = trimmed.replace(/^smsto?:/i, '');
    const parts = body.split(':');
    fields['Recipient'] = parts[0] || 'Unknown';
    if (parts[1]) fields['Message'] = parts.slice(1).join(':');
  } else if (lower.startsWith('tel:')) {
    subtype = 'PHONE';
    fields['Phone Number'] = trimmed.replace(/^tel:/i, '');
  } else if (lower.startsWith('mailto:')) {
    subtype = 'EMAIL';
    const [addr, query] = trimmed.replace(/^mailto:/i, '').split('?');
    fields['Email'] = addr || 'Unknown';
    if (query) fields['Parameters'] = query;
  } else if (/^begin:vcard/i.test(trimmed)) {
    subtype = 'VCARD';
    const fnMatch = trimmed.match(/FN:(.+)/i);
    const telMatch = trimmed.match(/TEL[^:]*:(.+)/i);
    const orgMatch = trimmed.match(/ORG:(.+)/i);
    if (fnMatch?.[1]) fields['Name'] = fnMatch[1].trim();
    if (telMatch?.[1]) fields['Phone'] = telMatch[1].trim();
    if (orgMatch?.[1]) fields['Organization'] = orgMatch[1].trim();
  } else if (lower.startsWith('geo:')) {
    subtype = 'GEO';
    fields['Coordinates'] = trimmed.replace(/^geo:/i, '');
  } else {
    fields['Text'] = trimmed;
  }

  return {
    kind: 'GENERIC',
    raw: trimmed,
    subtype,
    fields,
  };
}

const UrlShortenerRule: ThreatRule<UrlQrData> = {
  id: 'url_shortener',
  evaluate(data) {
    if (!SHORTENER_DOMAINS.has(data.host)) return null;
    return {
      id: 'url_shortener',
      title: `Hidden destination via URL shortener (${data.host})`,
      explanation:
        'Shortened links conceal the real destination website until after you tap them, a common trick in QR phishing.',
      severity: 'MEDIUM',
      points: 26,
    };
  },
};

const CleartextHttpRule: ThreatRule<UrlQrData> = {
  id: 'url_cleartext_http',
  evaluate(data) {
    if (data.protocol !== 'http') return null;
    return {
      id: 'url_cleartext_http',
      title: 'Unencrypted HTTP link (no HTTPS)',
      explanation:
        'This link uses plain HTTP instead of encrypted HTTPS. Data sent or viewed on this site can be intercepted or modified.',
      severity: 'MEDIUM',
      points: 24,
    };
  },
};

const IpAddressHostRule: ThreatRule<UrlQrData> = {
  id: 'url_ip_host',
  evaluate(data) {
    const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(data.host);
    const isIpv6 = data.host.startsWith('[') || data.host.includes(':');
    if (!isIpv4 && !isIpv6) return null;
    return {
      id: 'url_ip_host',
      title: 'Raw IP address instead of a domain name',
      explanation:
        'Legitimate services use domain names. Linking directly to a numeric IP address is a strong indicator of phishing or malware hosting.',
      severity: 'HIGH',
      points: 35,
    };
  },
};

const PunycodeHomographRule: ThreatRule<UrlQrData> = {
  id: 'url_punycode',
  evaluate(data) {
    const hasPunycode = data.host.includes('xn--') || /[^\x00-\x7F]/.test(data.host);
    if (!hasPunycode) return null;
    return {
      id: 'url_punycode',
      title: 'Lookalike internationalized domain (Punycode)',
      explanation:
        'This domain uses special encoded characters ("xn--") that can visually mimic famous brand names to trick you.',
      severity: 'HIGH',
      points: 40,
    };
  },
};

const SuspiciousTldRule: ThreatRule<UrlQrData> = {
  id: 'url_suspicious_tld',
  evaluate(data) {
    const parts = data.host.split('.');
    const tld = parts[parts.length - 1] ?? '';
    if (!SUSPICIOUS_TLDS.has(tld)) return null;
    return {
      id: 'url_suspicious_tld',
      title: `High-risk top-level domain (.${tld})`,
      explanation: `Domains ending in .${tld} are disproportionately abused for disposable phishing campaigns.`,
      severity: 'MEDIUM',
      points: 20,
    };
  },
};

const ExcessiveSubdomainsRule: ThreatRule<UrlQrData> = {
  id: 'url_excessive_subdomains',
  evaluate(data) {
    const labels = data.host.split('.').filter(Boolean);
    if (labels.length <= 4) return null;
    return {
      id: 'url_excessive_subdomains',
      title: 'Unusually deep subdomain chain',
      explanation: `This host has ${labels.length} domain segments, often used to push trusted-sounding brand names to the left while hiding the real domain at the end.`,
      severity: 'MEDIUM',
      points: 18,
    };
  },
};

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

const BrandLookalikeRule: ThreatRule<UrlQrData> = {
  id: 'url_brand_lookalike',
  evaluate(data) {
    const labels = data.host.split('.');
    const sld = labels.length >= 2 ? labels[labels.length - 2] : data.host;
    const normalized = sld
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/5/g, 's')
      .replace(/rn/g, 'm');

    for (const brand of TRUSTED_BRANDS) {
      if (sld === brand) return null;
      const dist = levenshtein(normalized, brand);
      const containsWithExtra =
        (sld.includes(brand) || normalized.includes(brand)) && sld !== brand;
      if (dist === 1 || (dist === 2 && brand.length >= 6) || containsWithExtra) {
        return {
          id: 'url_brand_lookalike',
          title: `Possible brand impersonation ("${sld}" vs "${brand}")`,
          explanation: `The domain "${data.host}" closely imitates "${brand}". Typosquatting domains are built to steal passwords or banking details.`,
          severity: 'CRITICAL',
          points: 45,
        };
      }
    }
    return null;
  },
};

const PhishingKeywordsRule: ThreatRule<UrlQrData> = {
  id: 'url_phishing_keywords',
  evaluate(data) {
    const target = `${data.host}${data.pathname}`.toLowerCase();
    const matched = PHISHING_KEYWORDS.filter((kw) => target.includes(kw));
    if (matched.length < 2 && !(matched.length === 1 && target.includes('kyc'))) {
      return null;
    }
    return {
      id: 'url_phishing_keywords',
      title: 'Phishing trigger words in link',
      explanation: `The link contains high-pressure terms (${matched.slice(0, 3).join(', ')}) frequently seen in credential-harvesting pages.`,
      severity: 'MEDIUM',
      points: 20,
    };
  },
};

const ObfuscatedLengthRule: ThreatRule<UrlQrData> = {
  id: 'url_obfuscated_long',
  evaluate(data) {
    const percentCount = (data.raw.match(/%[0-9a-fA-F]{2}/g) ?? []).length;
    if (data.raw.length <= 140 && percentCount < 5) return null;
    return {
      id: 'url_obfuscated_long',
      title: 'Long or heavily encoded URL',
      explanation:
        'Excessively long or percent-encoded URLs are often used to hide tracking payloads or mask redirects.',
      severity: 'LOW',
      points: 12,
    };
  },
};

const AtSymbolRule: ThreatRule<UrlQrData> = {
  id: 'url_at_symbol',
  evaluate(data) {
    const authority = data.raw.replace(/^https?:\/\//i, '').split('/')[0] ?? '';
    if (!authority.includes('@')) return null;
    return {
      id: 'url_at_symbol',
      title: 'Deceptive "@" symbol in web address',
      explanation:
        'Everything before "@" in a URL can be ignored by browsers while sending you to the site after "@", hiding the true destination.',
      severity: 'HIGH',
      points: 35,
    };
  },
};

const OpenRedirectRule: ThreatRule<UrlQrData> = {
  id: 'url_open_redirect',
  evaluate(data) {
    const entries = Object.entries(data.queryParams);
    const suspicious = entries.find(([key, val]) => {
      const lowerKey = key.toLowerCase();
      return OPEN_REDIRECT_KEYS.has(lowerKey) && /^https?:\/\//i.test(val);
    });
    if (!suspicious) return null;
    return {
      id: 'url_open_redirect',
      title: 'Open-redirect parameter detected',
      explanation: `The parameter "${suspicious[0]}" forwards you to another external link after landing, a common technique to abuse trusted domains.`,
      severity: 'MEDIUM',
      points: 25,
    };
  },
};

const DirectExecutableRule: ThreatRule<UrlQrData> = {
  id: 'url_executable_download',
  evaluate(data) {
    const lowerPath = data.pathname.toLowerCase();
    const matchedExt = EXECUTABLE_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
    if (!matchedExt) return null;
    return {
      id: 'url_executable_download',
      title: `Direct app/executable download (${matchedExt})`,
      explanation: `This link points directly to an installable file (${matchedExt}). Installing apps outside official app stores via QR codes is a prime malware delivery method.`,
      severity: 'CRITICAL',
      points: 55,
    };
  },
};

export const URL_RULES: ThreatRule<UrlQrData>[] = [
  UrlShortenerRule,
  CleartextHttpRule,
  IpAddressHostRule,
  PunycodeHomographRule,
  SuspiciousTldRule,
  ExcessiveSubdomainsRule,
  BrandLookalikeRule,
  PhishingKeywordsRule,
  ObfuscatedLengthRule,
  AtSymbolRule,
  OpenRedirectRule,
  DirectExecutableRule,
];

const GenericSuspiciousRule: ThreatRule<GenericQrData> = {
  id: 'generic_suspicious_payload',
  evaluate(data) {
    const lower = data.raw.toLowerCase();
    if (data.subtype === 'SMS' && /(otp|bank|kyc|prize|urgent|click)/i.test(lower)) {
      return {
        id: 'generic_suspicious_payload',
        title: 'Suspicious pre-filled SMS message',
        explanation:
          'This QR attempts to compose a text message with banking or reward terms. Never send unexpected automated SMS commands.',
        severity: 'HIGH',
        points: 35,
      };
    }
    if (data.subtype === 'TEXT' && /https?:\/\//i.test(data.raw)) {
      return {
        id: 'generic_suspicious_payload',
        title: 'Embedded link inside plain text',
        explanation: 'This text snippet contains an embedded link. Inspect it carefully before visiting.',
        severity: 'LOW',
        points: 15,
      };
    }
    return null;
  },
};

export function analyzeOtherQr(rawInput: string): {
  parsed: UrlQrData | GenericQrData;
  findings: ThreatFinding[];
  summary: string;
} {
  if (isUrlLike(rawInput)) {
    const parsed = parseUrlQr(rawInput);
    const findings = URL_RULES.map((rule) => rule.evaluate(parsed)).filter(
      (finding): finding is ThreatFinding => finding !== null,
    );
    const summary = `${parsed.host}${parsed.pathname !== '/' ? parsed.pathname : ''}`;
    return { parsed, findings, summary };
  }

  const parsed = parseGenericQr(rawInput);
  const genericFinding = GenericSuspiciousRule.evaluate(parsed);
  const findings = genericFinding ? [genericFinding] : [];
  const firstVal = Object.values(parsed.fields)[0] ?? parsed.raw;
  const summary = `${parsed.subtype}: ${firstVal.slice(0, 64)}`;
  return { parsed, findings, summary };
}
