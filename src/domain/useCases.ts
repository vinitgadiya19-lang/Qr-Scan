import { RiskThresholds, ShieldWording } from './constants';
import {
  ActionAvailability,
  AnalysisResult,
  FamilyVerdict,
  QrCategory,
  RiskLevel,
  RuleResult,
  RuleStatus,
  ScanSource,
  ThreatContext,
  ThreatFinding,
} from './models';

export function classifyQr(rawInput: string): QrCategory {
  const trimmed = rawInput.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('upi://')) {
    return 'PAYMENT';
  }
  if (/^wifi:/i.test(trimmed)) {
    return 'WIFI';
  }
  return 'OTHER';
}

export function determineRiskLevel(threatScore: number): RiskLevel {
  if (threatScore <= RiskThresholds.LOW_RISK_MAX) {
    return 'LOW_RISK';
  }
  if (threatScore <= RiskThresholds.SUSPICIOUS_MAX) {
    return 'SUSPICIOUS';
  }
  return 'DANGEROUS';
}

/**
 * Clamps every scan's displayed score to [MIN_DISPLAYED_SCORE..MAX_SCORE]
 * so 0% is never shown as a false safety guarantee.
 */
export function calculateSafetyScore(findings: ThreatFinding[]): number {
  const total = findings.reduce((sum, item) => sum + item.points, 0);
  return Math.max(RiskThresholds.MIN_DISPLAYED_SCORE, Math.min(RiskThresholds.MAX_SCORE, total));
}

/** Single domain gate for the 50% threshold rule used across analyzers and UI. */
export function isScoreBlocked(threatScore: number): boolean {
  return threatScore >= RiskThresholds.DANGEROUS_MIN;
}

export function determineActionAvailability(
  category: QrCategory,
  threatScore: number,
): ActionAvailability {
  const label =
    category === 'PAYMENT'
      ? 'Proceed to pay'
      : category === 'WIFI'
        ? 'Connect'
        : 'Open link';

  if (!isScoreBlocked(threatScore)) {
    return {
      isAllowed: true,
      actionLabel: label,
      blockedReason: null,
    };
  }

  return {
    isAllowed: false,
    actionLabel: label,
    blockedReason: `Blocked because the threat score is ${threatScore}% (threshold is ${RiskThresholds.DANGEROUS_MIN}% or higher). Do not proceed unless you have independently verified the source.`,
  };
}

const RULE_STATUS_RANK: Record<RuleStatus, number> = {
  FAILED: 0,
  WARNING: 1,
  PASSED: 2,
};

export function sortRuleResults(ruleResults: RuleResult[]): RuleResult[] {
  return [...ruleResults].sort((a, b) => RULE_STATUS_RANK[a.status] - RULE_STATUS_RANK[b.status]);
}

function formatScanSummaryHeadline(
  riskLevel: RiskLevel,
  threatScore: number,
  ruleResults: RuleResult[],
): string {
  const failedCount = ruleResults.filter((r) => r.status === 'FAILED').length;
  const warningCount = ruleResults.filter((r) => r.status === 'WARNING').length;
  const passedCount = ruleResults.filter((r) => r.status === 'PASSED').length;

  const tierText =
    riskLevel === 'LOW_RISK'
      ? 'Low risk'
      : riskLevel === 'SUSPICIOUS'
        ? 'Suspicious'
        : 'Dangerous';

  const parts: string[] = [];
  if (failedCount > 0) parts.push(`${failedCount} failed`);
  if (warningCount > 0) parts.push(`${warningCount} ${warningCount === 1 ? 'warning' : 'warnings'}`);
  parts.push(`${passedCount} ${passedCount === 1 ? 'check' : 'checks'} passed`);

  return `${tierText} (${threatScore}%) - ${parts.join(', ')}`;
}

function buildActionableAdvice(
  category: QrCategory,
  riskLevel: RiskLevel,
  findings: ThreatFinding[],
  source: ScanSource,
): string[] {
  const advice: string[] = [];
  const findingIds = new Set(findings.map((f) => f.id));

  if (findings.length === 0) {
    advice.push(ShieldWording.NO_SCANNER_GUARANTEE);
    if (source === 'CAMERA') {
      advice.push(ShieldWording.PHYSICAL_STICKER_TIP);
    }
    return advice;
  }

  if (findingIds.has('url_user_content_platform')) {
    const platformFinding = findings.find((f) => f.id === 'url_user_content_platform');
    const platformName =
      platformFinding?.title.replace('User-published content on ', '') ?? 'this platform';
    advice.push(
      `Check who gave you this QR, because anyone can publish on ${platformName}.`,
    );
    if (
      platformFinding?.explanation.includes('download') ||
      findingIds.has('url_executable_download')
    ) {
      advice.push('Do not download or run files from this page.');
    }
    if (platformFinding?.explanation.includes('credential') || findingIds.has('url_phishing_keywords')) {
      advice.push('Never enter passwords, OTPs, or personal details on user-hosted pages.');
    }
  }

  if (findingIds.has('url_executable_download') && !advice.some((a) => a.includes('download'))) {
    advice.push('Do not download or install APK or executable files from a QR link.');
  }
  if (findingIds.has('url_brand_lookalike') || findingIds.has('url_punycode')) {
    advice.push('Type the organization’s official website address yourself instead of using this QR.');
  }
  if (findingIds.has('url_cleartext_http')) {
    advice.push('Avoid entering passwords or payment details on unencrypted HTTP pages.');
  }
  if (findingIds.has('url_shortener')) {
    advice.push('Confirm the full destination URL with the sender before tapping a shortened link.');
  }

  if (category === 'PAYMENT') {
    if (riskLevel === 'DANGEROUS') {
      advice.push('Do not enter your UPI PIN or approve any payment request from this code.');
      advice.push(
        'Remember: you never scan a QR code to receive money — it only deducts money.',
      );
    } else {
      advice.push('Verify the recipient name and exact amount with the merchant before paying.');
    }
  } else if (category === 'WIFI') {
    if (riskLevel === 'DANGEROUS' || findingIds.has('wifi_open_network')) {
      advice.push('Do not join this Wi-Fi network; use mobile data for anything sensitive.');
      advice.push('Confirm the exact official network name and security with venue staff.');
    } else {
      advice.push('Confirm this is the venue’s genuine network before connecting.');
    }
  }

  if (riskLevel === 'LOW_RISK') {
    advice.push(ShieldWording.NO_SCANNER_GUARANTEE);
  } else if (advice.length === 0) {
    advice.push('Verify the source independently before taking any action on this QR.');
  }

  if (source === 'CAMERA') {
    advice.push(ShieldWording.PHYSICAL_STICKER_TIP);
  }

  return Array.from(new Set(advice));
}

export function buildThreatContext(
  category: QrCategory,
  riskLevel: RiskLevel,
  threatScore: number,
  findings: ThreatFinding[],
  ruleResults: RuleResult[],
  source: ScanSource,
): ThreatContext {
  const sortedRules = sortRuleResults(ruleResults);
  const headline = formatScanSummaryHeadline(riskLevel, threatScore, sortedRules);

  const flaggedRules = sortedRules.filter((r) => r.status !== 'PASSED');
  let whyFlagged: string;

  if (riskLevel === 'DANGEROUS') {
    const reasons = flaggedRules
      .slice(0, 3)
      .map((r) => `${r.title} (${r.explanation})`)
      .join('; ');
    whyFlagged = `Classified as dangerous (${threatScore}%): ${reasons}. Because the threat score is 50% or higher, the action button is locked.`;
  } else if (riskLevel === 'SUSPICIOUS') {
    const reasons = flaggedRules
      .slice(0, 3)
      .map((r) => `${r.title} (${r.explanation})`)
      .join('; ');
    whyFlagged = `Marked suspicious (${threatScore}%): ${reasons}. Review each check below before deciding whether to proceed.`;
  } else if (flaggedRules.length > 0) {
    const reasons = flaggedRules
      .map((r) => `${r.title}: ${r.explanation}`)
      .join('; ');
    whyFlagged = `${ShieldWording.NO_KNOWN_THREATS} ${reasons}. ${ShieldWording.NO_SCANNER_GUARANTEE}`;
  } else {
    whyFlagged = `${ShieldWording.NO_KNOWN_THREATS} ${ShieldWording.NO_SCANNER_GUARANTEE}`;
  }

  return {
    headline,
    whyFlagged,
    actionableAdvice: buildActionableAdvice(category, riskLevel, findings, source),
  };
}

export function formatScanSourceLabel(source: ScanSource): string {
  switch (source) {
    case 'CAMERA':
      return 'Camera scan';
    case 'UPLOAD':
      return 'Uploaded image';
    case 'SAMPLE':
      return 'Demo data';
  }
}

export function formatActionReadyMessage(result: AnalysisResult): string {
  if (result.parsed.kind === 'URL') {
    return `Below ${RiskThresholds.DANGEROUS_MIN}% threat threshold. Destination ready: ${result.parsed.normalizedUrl}`;
  }
  if (result.parsed.kind === 'PAYMENT') {
    return `Payment intent ready for your UPI app: ${result.parsed.payeeName ?? result.parsed.payeeAddress ?? 'Recipient'}`;
  }
  if (result.parsed.kind === 'WIFI') {
    return `Wi-Fi credentials ready to connect to "${result.parsed.ssid ?? 'Network'}" (${result.parsed.securityType}).`;
  }
  return `Content ready: ${result.rawContent}`;
}

export function filterHistoryResults(
  items: AnalysisResult[],
  query: string,
  categoryFilter: 'ALL' | QrCategory,
  riskFilter: 'ALL' | RiskLevel,
): AnalysisResult[] {
  const q = query.trim().toLowerCase();
  return items.filter((item) => {
    if (categoryFilter !== 'ALL' && item.category !== categoryFilter) return false;
    if (riskFilter !== 'ALL' && item.riskLevel !== riskFilter) return false;
    if (!q) return true;
    return (
      item.summary.toLowerCase().includes(q) ||
      item.rawContent.toLowerCase().includes(q) ||
      item.category.toLowerCase().includes(q)
    );
  });
}

export function mapToFamilyVerdict(result: AnalysisResult): FamilyVerdict {
  if (result.riskLevel === 'LOW_RISK') {
    const sentence = ShieldWording.FAMILY_GREEN_SENTENCE;
    return {
      tone: 'GREEN',
      headline: 'No warnings found',
      sentence,
      spokenText: `No warnings found. ${sentence}`,
    };
  }

  if (result.riskLevel === 'SUSPICIOUS') {
    const sentence = 'Be careful - ask someone you trust first.';
    return {
      tone: 'YELLOW',
      headline: 'Be careful',
      sentence,
      spokenText: `Be careful. ${sentence}`,
    };
  }

  const sentence =
    result.category === 'PAYMENT'
      ? 'Do not pay this — it shows strong signs of a payment scam.'
      : result.category === 'WIFI'
        ? 'Do not connect — this Wi-Fi network is unsafe.'
        : 'Do not open this.';
  return {
    tone: 'RED',
    headline: 'Stop — not safe',
    sentence,
    spokenText: `Stop. ${sentence}`,
  };
}
