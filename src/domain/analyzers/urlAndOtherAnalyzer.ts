import {
  EXECUTABLE_EXTENSIONS,
  OPEN_REDIRECT_KEYS,
  PLATFORM_CREDENTIAL_KEYWORDS,
  PLATFORM_DOWNLOAD_EXTENSIONS,
  PHISHING_KEYWORDS,
  PenaltyWeights,
  SHORTENER_DOMAINS,
  SUSPICIOUS_TLDS,
  TRUSTED_BRANDS,
} from '../constants';
import {
  GenericQrData,
  GenericSubtype,
  RuleResult,
  ThreatFinding,
  ThreatRule,
  UrlQrData,
} from '../models';
import { matchUserContentPlatform } from './userContentPlatforms';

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
    } catch (err) {
      console.warn('URL parsing fell back to string split:', err);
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

function findingToStatus(finding: ThreatFinding): RuleResult['status'] {
  return finding.severity === 'CRITICAL' || finding.severity === 'HIGH' ? 'FAILED' : 'WARNING';
}

export const UserContentHostingRule: ThreatRule<UrlQrData> = {
  id: 'url_user_content_platform',
  ruleName: 'Platform check',
  evaluate(data) {
    const platform = matchUserContentPlatform(data.host);
    if (!platform) return null;

    const lowerPath = data.pathname.toLowerCase();
    const queryStr = Object.entries(data.queryParams)
      .map(([k, v]) => `${k}=${v}`)
      .join('&')
      .toLowerCase();
    const pathAndQuery = `${lowerPath}?${queryStr}`;

    const hasDownloadPattern =
      lowerPath.includes('/releases/download/') ||
      lowerPath.includes('/raw/') ||
      PLATFORM_DOWNLOAD_EXTENSIONS.some((ext) => lowerPath.endsWith(ext));

    const hasCredentialPattern = PLATFORM_CREDENTIAL_KEYWORDS.some((kw) =>
      pathAndQuery.includes(kw),
    );

    let points: number = PenaltyWeights.PLATFORM_BASE;
    const extras: string[] = [];
    if (hasDownloadPattern) {
      points += PenaltyWeights.PLATFORM_DOWNLOAD;
      extras.push('direct file download or release path');
    }
    if (hasCredentialPattern) {
      points += PenaltyWeights.PLATFORM_CREDENTIAL;
      extras.push('login or credential wording in the link');
    }

    const extraNote =
      extras.length > 0 ? ` Additional risk detected: ${extras.join(' and ')}.` : '';

    return {
      id: this.id,
      title: `User-published content on ${platform.displayName}`,
      explanation: `This link points to ${platform.displayName}, where anyone can publish content. The platform itself is legitimate, but the page owner is unknown, so verify who shared this QR.${extraNote}`,
      severity: extras.length > 0 ? 'MEDIUM' : 'INFO',
      points,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: 'WARNING',
        explanation: `anyone can publish on ${data.host}`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `${data.host} is not a shared user-content platform`,
      penalty: 0,
    };
  },
};

export const UrlShortenerRule: ThreatRule<UrlQrData> = {
  id: 'url_shortener',
  ruleName: 'URL shortener',
  evaluate(data) {
    if (!SHORTENER_DOMAINS.has(data.host)) return null;
    return {
      id: 'url_shortener',
      title: `Hidden destination via URL shortener (${data.host})`,
      explanation:
        'Shortened links conceal the real destination website until after you tap them, a common trick in QR phishing.',
      severity: 'MEDIUM',
      points: PenaltyWeights.URL_SHORTENER,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `${data.host} hides the final destination behind a shortener`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `${data.host} is not a shortener`,
      penalty: 0,
    };
  },
};

export const CleartextHttpRule: ThreatRule<UrlQrData> = {
  id: 'url_cleartext_http',
  ruleName: 'HTTPS',
  evaluate(data) {
    if (data.protocol !== 'http') return null;
    return {
      id: 'url_cleartext_http',
      title: 'Unencrypted HTTP link (no HTTPS)',
      explanation:
        'This link uses plain HTTP instead of encrypted HTTPS. Data sent or viewed on this site can be intercepted or modified.',
      severity: 'MEDIUM',
      points: PenaltyWeights.URL_CLEARTEXT_HTTP,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: 'the link uses unencrypted HTTP instead of HTTPS',
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: 'the link uses an encrypted connection',
      penalty: 0,
    };
  },
};

export const IpAddressHostRule: ThreatRule<UrlQrData> = {
  id: 'url_ip_host',
  ruleName: 'IP address host',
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
      points: PenaltyWeights.URL_IP_HOST,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `${data.host} is a raw numeric IP address instead of a domain`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `${data.host} uses a standard domain name`,
      penalty: 0,
    };
  },
};

export const PunycodeHomographRule: ThreatRule<UrlQrData> = {
  id: 'url_punycode',
  ruleName: 'Domain characters',
  evaluate(data) {
    const hasPunycode = data.host.includes('xn--') || /[^\x00-\x7F]/.test(data.host);
    if (!hasPunycode) return null;
    return {
      id: 'url_punycode',
      title: 'Lookalike internationalized domain (Punycode)',
      explanation:
        'This domain uses special encoded characters ("xn--") that can visually mimic famous brand names to trick you.',
      severity: 'HIGH',
      points: PenaltyWeights.URL_PUNYCODE,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `${data.host} contains punycode or non-ASCII homograph characters`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: 'no lookalike characters found',
      penalty: 0,
    };
  },
};

export const SuspiciousTldRule: ThreatRule<UrlQrData> = {
  id: 'url_suspicious_tld',
  ruleName: 'Top-level domain',
  evaluate(data) {
    const parts = data.host.split('.');
    const tld = parts[parts.length - 1] ?? '';
    if (!SUSPICIOUS_TLDS.has(tld)) return null;
    return {
      id: 'url_suspicious_tld',
      title: `High-risk top-level domain (.${tld})`,
      explanation: `Domains ending in .${tld} are disproportionately abused for disposable phishing campaigns.`,
      severity: 'MEDIUM',
      points: PenaltyWeights.URL_SUSPICIOUS_TLD,
    };
  },
  describeCheck(data, finding) {
    const parts = data.host.split('.');
    const tld = parts[parts.length - 1] ?? '';
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `.${tld} is commonly used for disposable phishing sites`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `.${tld} is not on the high-abuse TLD list`,
      penalty: 0,
    };
  },
};

export const ExcessiveSubdomainsRule: ThreatRule<UrlQrData> = {
  id: 'url_excessive_subdomains',
  ruleName: 'Subdomain depth',
  evaluate(data) {
    const labels = data.host.split('.').filter(Boolean);
    if (labels.length <= 4) return null;
    return {
      id: 'url_excessive_subdomains',
      title: 'Unusually deep subdomain chain',
      explanation: `This host has ${labels.length} domain segments, often used to push trusted-sounding brand names to the left while hiding the real domain at the end.`,
      severity: 'MEDIUM',
      points: PenaltyWeights.URL_EXCESSIVE_SUBDOMAINS,
    };
  },
  describeCheck(data, finding) {
    const count = data.host.split('.').filter(Boolean).length;
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `${data.host} has ${count} nested domain levels`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `${data.host} has a normal subdomain depth (${count} labels)`,
      penalty: 0,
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

export const BrandLookalikeRule: ThreatRule<UrlQrData> = {
  id: 'url_brand_lookalike',
  ruleName: 'Brand lookalike check',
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
          points: PenaltyWeights.URL_BRAND_LOOKALIKE,
        };
      }
    }
    return null;
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `${data.host} closely imitates a well-known brand`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `no typosquatting detected on ${data.host}`,
      penalty: 0,
    };
  },
};

export const PhishingKeywordsRule: ThreatRule<UrlQrData> = {
  id: 'url_phishing_keywords',
  ruleName: 'Phishing keywords',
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
      points: PenaltyWeights.URL_PHISHING_KEYWORDS,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `path "${data.pathname}" includes credential-harvesting terms`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: 'no high-pressure phishing keyword clusters in path',
      penalty: 0,
    };
  },
};

export const ObfuscatedLengthRule: ThreatRule<UrlQrData> = {
  id: 'url_obfuscated_long',
  ruleName: 'URL length & encoding',
  evaluate(data) {
    const percentCount = (data.raw.match(/%[0-9a-fA-F]{2}/g) ?? []).length;
    if (data.raw.length <= 140 && percentCount < 5) return null;
    return {
      id: 'url_obfuscated_long',
      title: 'Long or heavily encoded URL',
      explanation:
        'Excessively long or percent-encoded URLs are often used to hide tracking payloads or mask redirects.',
      severity: 'LOW',
      points: PenaltyWeights.URL_OBFUSCATED_LONG,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `URL is ${data.raw.length} characters or heavily percent-encoded`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `URL length (${data.raw.length} chars) is clean and readable`,
      penalty: 0,
    };
  },
};

export const AtSymbolRule: ThreatRule<UrlQrData> = {
  id: 'url_at_symbol',
  ruleName: 'Userinfo @ masking',
  evaluate(data) {
    const authority = data.raw.replace(/^https?:\/\//i, '').split('/')[0] ?? '';
    if (!authority.includes('@')) return null;
    return {
      id: 'url_at_symbol',
      title: 'Deceptive "@" symbol in web address',
      explanation:
        'Everything before "@" in a URL can be ignored by browsers while sending you to the site after "@", hiding the true destination.',
      severity: 'HIGH',
      points: PenaltyWeights.URL_AT_SYMBOL,
    };
  },
  describeCheck(_data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: 'authority section uses "@" to disguise the real host',
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: 'no deceptive "@" userinfo found in host',
      penalty: 0,
    };
  },
};

export const OpenRedirectRule: ThreatRule<UrlQrData> = {
  id: 'url_open_redirect',
  ruleName: 'Open-redirect check',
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
      points: PenaltyWeights.URL_OPEN_REDIRECT,
    };
  },
  describeCheck(_data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: 'query parameter redirects onward to an external URL',
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: 'no external redirect parameters found',
      penalty: 0,
    };
  },
};

export const DirectExecutableRule: ThreatRule<UrlQrData> = {
  id: 'url_executable_download',
  ruleName: 'Executable download',
  evaluate(data) {
    const lowerPath = data.pathname.toLowerCase();
    const matchedExt = EXECUTABLE_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
    if (!matchedExt) return null;
    return {
      id: 'url_executable_download',
      title: `Direct app/executable download (${matchedExt})`,
      explanation: `This link points directly to an installable file (${matchedExt}). Installing apps outside official app stores via QR codes is a prime malware delivery method.`,
      severity: 'CRITICAL',
      points: PenaltyWeights.URL_EXECUTABLE_DOWNLOAD,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `path "${data.pathname}" links directly to an installable file`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: 'does not point directly to an executable or APK installer',
      penalty: 0,
    };
  },
};

export const URL_RULES: ThreatRule<UrlQrData>[] = [
  UserContentHostingRule,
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
  ruleName: 'Payload content check',
  evaluate(data) {
    const lower = data.raw.toLowerCase();
    if (data.subtype === 'SMS' && /(otp|bank|kyc|prize|urgent|click)/i.test(lower)) {
      return {
        id: 'generic_suspicious_payload',
        title: 'Suspicious pre-filled SMS message',
        explanation:
          'This QR attempts to compose a text message with banking or reward terms. Never send unexpected automated SMS commands.',
        severity: 'HIGH',
        points: PenaltyWeights.GENERIC_SUSPICIOUS_SMS,
      };
    }
    if (data.subtype === 'TEXT' && /https?:\/\//i.test(data.raw)) {
      return {
        id: 'generic_suspicious_payload',
        title: 'Embedded link inside plain text',
        explanation: 'This text snippet contains an embedded link. Inspect it carefully before visiting.',
        severity: 'LOW',
        points: PenaltyWeights.GENERIC_EMBEDDED_LINK,
      };
    }
    return null;
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: finding.title,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `${data.subtype} payload contains no suspicious commands`,
      penalty: 0,
    };
  },
};

export function analyzeOtherQr(rawInput: string): {
  parsed: UrlQrData | GenericQrData;
  findings: ThreatFinding[];
  ruleResults: RuleResult[];
  summary: string;
} {
  if (isUrlLike(rawInput)) {
    const parsed = parseUrlQr(rawInput);
    const findings: ThreatFinding[] = [];
    const ruleResults: RuleResult[] = [];
    for (const rule of URL_RULES) {
      const finding = rule.evaluate(parsed);
      if (finding) findings.push(finding);
      ruleResults.push(rule.describeCheck(parsed, finding));
    }
    const summary = `${parsed.host}${parsed.pathname !== '/' ? parsed.pathname : ''}`;
    return { parsed, findings, ruleResults, summary };
  }

  const parsed = parseGenericQr(rawInput);
  const genericFinding = GenericSuspiciousRule.evaluate(parsed);
  const findings = genericFinding ? [genericFinding] : [];
  const ruleResults = [GenericSuspiciousRule.describeCheck(parsed, genericFinding)];
  const firstVal = Object.values(parsed.fields)[0] ?? parsed.raw;
  const summary = `${parsed.subtype}: ${firstVal.slice(0, 64)}`;
  return { parsed, findings, ruleResults, summary };
}
