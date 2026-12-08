import {
  ActionAvailability,
  AnalysisResult,
  FamilyVerdict,
  FindingSeverity,
  QrCategory,
  RiskLevel,
  RiskThresholds,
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
  if (threatScore <= RiskThresholds.SAFE_MAX) {
    return 'SAFE';
  }
  if (threatScore <= RiskThresholds.SUSPICIOUS_MAX) {
    return 'SUSPICIOUS';
  }
  return 'DANGEROUS';
}

export function calculateSafetyScore(findings: ThreatFinding[]): number {
  const total = findings.reduce((sum, item) => sum + item.points, 0);
  return Math.max(0, Math.min(RiskThresholds.MAX_SCORE, total));
}

/**
 * Strict domain business rule for action gating:
 * < 50% -> Action enabled
 * >= 50% -> Action disabled and blocked with clear explanation
 */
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

  if (threatScore < RiskThresholds.DANGEROUS_MIN) {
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

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function formatReasonList(titles: string[]): string {
  const cleaned = titles.map((t) => t.charAt(0).toLowerCase() + t.slice(1));
  if (cleaned.length === 0) return '';
  if (cleaned.length === 1) return cleaned[0];
  if (cleaned.length === 2) return `${cleaned[0]} and ${cleaned[1]}`;
  return `${cleaned.slice(0, -1).join(', ')}, and ${cleaned[cleaned.length - 1]}`;
}

export function buildThreatContext(
  category: QrCategory,
  riskLevel: RiskLevel,
  threatScore: number,
  findings: ThreatFinding[],
): ThreatContext {
  const sorted = [...findings].sort(
    (a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || b.points - a.points,
  );
  const topReasons = formatReasonList(sorted.slice(0, 3).map((f) => f.title));
  const categorySubject =
    category === 'PAYMENT'
      ? 'payment QR code'
      : category === 'WIFI'
        ? 'Wi-Fi QR code'
        : 'QR code';

  if (riskLevel === 'DANGEROUS') {
    const whyFlagged = topReasons
      ? `This ${categorySubject} was classified as dangerous (${threatScore}%) because our on-device checks flagged ${topReasons}. Combined, these signals strongly match known scam, interception, or malware patterns, so the action button has been locked.`
      : `This ${categorySubject} reached a ${threatScore}% threat score (at or above the ${RiskThresholds.DANGEROUS_MIN}% safety cutoff) and has been blocked for your protection.`;

    const actionableAdvice =
      category === 'PAYMENT'
        ? [
            'Do not enter your UPI PIN or approve any payment request from this code.',
            'Remember: you never scan a QR code to receive money — it only deducts money from your account.',
            'Confirm the recipient through an official phone number or in person before paying.',
          ]
        : category === 'WIFI'
          ? [
              'Do not join this Wi-Fi network; switch to cellular mobile data for anything sensitive.',
              'Ask venue staff to confirm the exact official network name and password in person.',
              'If your phone previously saved a network with this name, remove it from saved networks.',
            ]
          : [
              'Close this scan immediately without visiting the link or downloading any files.',
              'Never enter passwords, bank details, or one-time codes after scanning an untrusted QR.',
              'If you need to reach this service, type its official web address yourself in a browser.',
            ];

    return {
      headline: `Why this ${categorySubject} is dangerous`,
      whyFlagged,
      actionableAdvice,
    };
  }

  if (riskLevel === 'SUSPICIOUS') {
    const whyFlagged = topReasons
      ? `This ${categorySubject} was marked suspicious (${threatScore}%) because it triggered cautionary checks for ${topReasons}. While it is below the 50% block threshold, there is enough unusual behavior to double-check before acting.`
      : `This ${categorySubject} scored ${threatScore}%, placing it in the caution range (${RiskThresholds.SAFE_MAX + 1}%–${RiskThresholds.SUSPICIOUS_MAX}%).`;

    const actionableAdvice =
      category === 'PAYMENT'
        ? [
            'Verify the displayed recipient name and exact amount with the merchant before paying.',
            'Cancel immediately if anyone told you scanning this code will deposit money.',
          ]
        : category === 'WIFI'
          ? [
              'Confirm with staff that this is their genuine guest network before connecting.',
              'Avoid logging into banking or email apps while connected to an unverified hotspot.',
            ]
          : [
              'Inspect the destination web address carefully for misspellings before signing in.',
              'Prefer navigating to the organization’s official website directly instead of following the QR.',
            ];

    return {
      headline: `Why caution is advised`,
      whyFlagged,
      actionableAdvice,
    };
  }

  const whyFlagged = topReasons
    ? `This ${categorySubject} scored ${threatScore}% (safe range 0–${RiskThresholds.SAFE_MAX}%), with only a minor informational note for ${topReasons}.`
    : `This ${categorySubject} passed every on-device security rule with a ${threatScore}% threat score and no warning signs detected.`;

  const actionableAdvice =
    category === 'PAYMENT'
      ? [
          'Still glance at the recipient name and amount inside your UPI app before entering your PIN.',
        ]
      : category === 'WIFI'
        ? [
            'Verify the network name matches what the venue or host posted before connecting.',
          ]
        : [
            'Check that the QR sticker has not been physically pasted over another sign before proceeding.',
          ];

  return {
    headline: 'Why this scan looks safe',
    whyFlagged,
    actionableAdvice,
  };
}

export function mapToFamilyVerdict(result: AnalysisResult): FamilyVerdict {
  if (result.riskLevel === 'SAFE') {
    const sentence =
      result.category === 'PAYMENT'
        ? 'Safe to pay — remember you only scan to send money, never to receive it.'
        : result.category === 'WIFI'
          ? 'Safe to connect to this Wi-Fi network.'
          : 'Safe to open.';
    return {
      tone: 'GREEN',
      headline: 'Looks safe',
      sentence,
      spokenText: `Looks safe. ${sentence}`,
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
