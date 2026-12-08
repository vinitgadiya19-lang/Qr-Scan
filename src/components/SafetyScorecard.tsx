import React, { useState } from 'react';
import {
  ArrowLeft,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  CreditCard,
  ExternalLink,
  Info,
  Link2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  Users,
  Wifi,
  WifiOff,
} from 'lucide-react';
import { RiskThresholds, ShieldWording } from '../domain/constants';
import {
  AnalysisResult,
  FindingSeverity,
  RiskLevel,
  RuleResult,
  RuleStatus,
  SignalRating,
  WifiEnvironmentScan,
} from '../domain/models';
import {
  buildThreatContext,
  formatActionReadyMessage,
  formatScanSourceLabel,
  sortRuleResults,
} from '../domain/useCases';
import { FamilyModeCard } from './FamilyModeCard';
import { ThreatScoreGauge } from './ThreatScoreGauge';

interface SafetyScorecardProps {
  result: AnalysisResult;
  familyMode: boolean;
  checksExpanded: boolean;
  onToggleChecksExpanded: () => void;
  onToggleFamilyMode: () => void;
  onScanAnother: () => void;
  onReanalyzeWifiEnv?: (env: WifiEnvironmentScan) => void;
}

const SEVERITY_CONFIG: Record<
  FindingSeverity,
  { label: string; bg: string; Icon: React.ComponentType<{ className?: string }> }
> = {
  CRITICAL: {
    label: 'Critical risk',
    bg: 'bg-[#FCE1EE] dark:bg-[#3E1D2B]',
    Icon: ShieldAlert,
  },
  HIGH: {
    label: 'High risk',
    bg: 'bg-[#FCE1EE] dark:bg-[#3E1D2B]',
    Icon: ShieldAlert,
  },
  MEDIUM: {
    label: 'Medium risk',
    bg: 'bg-[#FDF09E] dark:bg-[#3A3118]',
    Icon: TriangleAlert,
  },
  LOW: {
    label: 'Low risk',
    bg: 'bg-[#FFF9D6] dark:bg-[#2C2719]',
    Icon: TriangleAlert,
  },
  INFO: {
    label: 'Advisory note',
    bg: 'bg-[#DCEBFE] dark:bg-[#1E2E42]',
    Icon: Info,
  },
};

export const SafetyScorecard: React.FC<SafetyScorecardProps> = ({
  result,
  familyMode,
  checksExpanded,
  onToggleChecksExpanded,
  onToggleFamilyMode,
  onScanAnother,
  onReanalyzeWifiEnv,
}) => {
  const [copied, setCopied] = useState(false);
  const [actionConfirmText, setActionConfirmText] = useState<string | null>(null);

  function handleProceedAction() {
    if (!result.actionAvailability.isAllowed) return;
    setActionConfirmText(formatActionReadyMessage(result));
  }

  async function handleCopyRaw() {
    try {
      await navigator.clipboard.writeText(result.rawContent);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch (err) {
      console.warn('Clipboard copy failed:', err);
    }
  }

  if (familyMode) {
    return (
      <div className="space-y-6">
        <button
          type="button"
          onClick={onScanAnother}
          className="inline-flex items-center gap-2 text-sm font-semibold text-[#141413] dark:text-[#F4EFE6] hover:underline min-h-[44px]"
        >
          <ArrowLeft className="w-4 h-4" aria-hidden="true" />
          <span>Scan another QR</span>
        </button>

        <FamilyModeCard
          result={result}
          onProceedAction={handleProceedAction}
          onExitFamilyMode={onToggleFamilyMode}
        />

        {actionConfirmText && (
          <div className="max-w-2xl mx-auto shield-card rounded-2xl bg-[#D9F7E8] dark:bg-[#1A3327] p-4 flex items-center justify-between gap-4">
            <span className="text-sm font-medium text-[#141413] dark:text-[#F4EFE6]">
              {actionConfirmText}
            </span>
            {result.parsed.kind === 'URL' && (
              <a
                href={result.parsed.normalizedUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="shield-pill-btn bg-white text-[#141413] px-4 py-2 rounded-full text-xs font-semibold whitespace-nowrap shrink-0"
              >
                Continue to site
              </a>
            )}
          </div>
        )}
      </div>
    );
  }

  const CategoryIcon =
    result.category === 'PAYMENT' ? CreditCard : result.category === 'WIFI' ? Wifi : Link2;

  const ruleResults = sortRuleResults(result.ruleResults ?? []);
  const threatContext =
    result.threatContext ??
    buildThreatContext(
      result.category,
      result.riskLevel,
      result.threatScore,
      result.findings,
      ruleResults,
      result.source,
    );

  return (
    <div className="space-y-6">
      {/* Top Action Strip: Back + Prominent Family Mode Button */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onScanAnother}
          className="shield-pill-btn bg-white dark:bg-[#24212C] text-[#141413] dark:text-[#F4EFE6] px-4 py-2 rounded-full text-sm font-semibold flex items-center gap-2 min-h-[44px]"
        >
          <ArrowLeft className="w-4 h-4" aria-hidden="true" />
          <span>Scan another</span>
        </button>

        <button
          type="button"
          onClick={onToggleFamilyMode}
          className="shield-pill-btn bg-[#FDF09E] dark:bg-[#3A3118] text-[#141413] dark:text-[#F4EFE6] px-5 py-2.5 rounded-full text-sm font-bold flex items-center gap-2 min-h-[48px]"
        >
          <Users className="w-4 h-4" aria-hidden="true" />
          <span>Family Mode</span>
        </button>
      </div>

      {/* Prominent Payment Educational Banner (ALWAYS shown for PAYMENT QR) */}
      {result.category === 'PAYMENT' && (
        <div
          role="note"
          className="shield-card rounded-2xl bg-[#FDF09E] dark:bg-[#3A3118] p-5 flex items-start gap-4"
        >
          <div className="shield-icon-tile w-11 h-11 rounded-xl flex items-center justify-center shrink-0">
            <TriangleAlert className="w-5 h-5 text-[#B45309] dark:text-[#FDE68A]" aria-hidden="true" />
          </div>
          <div>
            <h3 className="font-semibold text-base text-[#141413] dark:text-[#F4EFE6]">
              Payment Safety Reminder
            </h3>
            <p className="text-sm text-[#141413]/90 dark:text-[#F4EFE6]/90 mt-1 leading-relaxed">
              {ShieldWording.PAYMENT_EDUCATION_BANNER}
            </p>
          </div>
        </div>
      )}

      {/* Scorecard Hero Row: Gauge + Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-4">
          <ThreatScoreGauge score={result.threatScore} riskLevel={result.riskLevel} />
        </div>

        <div className="lg:col-span-8 shield-card rounded-2xl bg-[#FFF9D6] dark:bg-[#232018] p-6 flex flex-col justify-between gap-4">
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="text-xs font-semibold text-[#141413]/70 dark:text-[#F4EFE6]/70">
                {result.category} · {formatScanSourceLabel(result.source)} ·{' '}
                {new Date(result.timestamp).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                })}
              </div>
              <h2 className="font-editorial text-2xl sm:text-3xl font-semibold text-[#141413] dark:text-[#F4EFE6] mt-1 break-words">
                {result.summary}
              </h2>
            </div>
            <div className="shield-icon-tile w-12 h-12 rounded-xl flex items-center justify-center shrink-0">
              <CategoryIcon className="w-6 h-6 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
            </div>
          </div>

          <div className="rounded-xl border border-[#141413]/20 dark:border-white/15 bg-white/80 dark:bg-[#18161D] p-3 flex items-center justify-between gap-3">
            <code className="font-mono-code text-xs text-[#141413] dark:text-[#F4EFE6] break-all line-clamp-2">
              {result.rawContent}
            </code>
            <button
              type="button"
              onClick={handleCopyRaw}
              aria-label="Copy raw QR payload"
              className="p-2 rounded-lg hover:bg-black/5 dark:hover:bg-white/10 shrink-0 min-h-[40px] min-w-[40px] flex items-center justify-center"
            >
              {copied ? (
                <CheckCircle2 className="w-4 h-4 text-[#15803D]" aria-hidden="true" />
              ) : (
                <Copy className="w-4 h-4 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
              )}
            </button>
          </div>

          {/* Action Gating Controls (<50% enabled, >=50% disabled) */}
          <div className="pt-1 space-y-2.5">
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={!result.actionAvailability.isAllowed}
                onClick={handleProceedAction}
                className={`shield-pill-btn px-6 py-3 rounded-full text-sm font-bold flex items-center gap-2 min-h-[48px] ${
                  result.actionAvailability.isAllowed
                    ? 'bg-[#FF4081] text-white'
                    : 'bg-[#E5E0D5] dark:bg-white/10 text-[#141413]/60 dark:text-white/40'
                }`}
              >
                {result.actionAvailability.isAllowed ? (
                  <ExternalLink className="w-4 h-4" aria-hidden="true" />
                ) : (
                  <Lock className="w-4 h-4" aria-hidden="true" />
                )}
                <span>{result.actionAvailability.actionLabel}</span>
              </button>
              <span className="text-xs text-[#141413]/70 dark:text-[#F4EFE6]/70">
                {result.actionAvailability.isAllowed
                  ? `Never auto-opened · Threat score below ${RiskThresholds.DANGEROUS_MIN}% threshold`
                  : 'Action locked by QR Shield safety policy'}
              </span>
            </div>

            {result.actionAvailability.blockedReason && (
              <div
                role="alert"
                className="rounded-xl border border-[#BE123C]/40 bg-[#FCE1EE] dark:bg-[#3E1D2B] px-4 py-2.5 text-xs font-medium text-[#881337] dark:text-[#FECDD3] flex items-center gap-2"
              >
                <Ban className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{result.actionAvailability.blockedReason}</span>
              </div>
            )}

            {actionConfirmText && (
              <div className="rounded-xl border border-[#15803D]/40 bg-[#D9F7E8] dark:bg-[#1A3327] px-4 py-3 text-xs font-medium text-[#14532D] dark:text-[#A7F3D0] flex flex-wrap items-center justify-between gap-3">
                <span>{actionConfirmText}</span>
                {result.parsed.kind === 'URL' && (
                  <a
                    href={result.parsed.normalizedUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="underline font-bold"
                  >
                    Open in new tab
                  </a>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Why this scan... / Checks performed & actionable security advice */}
      <ThreatContextCard
        riskLevel={result.riskLevel}
        context={threatContext}
        ruleResults={ruleResults}
        checksExpanded={checksExpanded}
        onToggleChecksExpanded={onToggleChecksExpanded}
      />

      {/* Category-Specific Parsed Inspection Details */}
      <CategoryBreakdownCard result={result} onReanalyzeWifiEnv={onReanalyzeWifiEnv} />

      {/* Findings List */}
      <section aria-labelledby="findings-heading" className="space-y-3">
        <div className="flex items-center justify-between">
          <h3
            id="findings-heading"
            className="font-editorial text-2xl font-semibold text-[#141413] dark:text-[#F4EFE6]"
          >
            Security findings ({result.findings.length})
          </h3>
          <span className="text-xs text-[#141413]/65 dark:text-[#F4EFE6]/65">
            On-device rule engine
          </span>
        </div>

        {result.findings.length === 0 ? (
          <div className="shield-card rounded-2xl bg-[#D9F7E8] dark:bg-[#1A3327] p-5 flex items-center gap-4">
            <div className="shield-icon-tile w-10 h-10 rounded-xl flex items-center justify-center shrink-0">
              <ShieldCheck className="w-5 h-5 text-[#15803D]" aria-hidden="true" />
            </div>
            <div>
              <div className="font-semibold text-base text-[#141413] dark:text-[#F4EFE6]">
                {ShieldWording.NO_KNOWN_THREATS}
              </div>
              <p className="text-sm text-[#141413]/80 dark:text-[#F4EFE6]/80 mt-0.5">
                {ShieldWording.NO_SCANNER_GUARANTEE}
              </p>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {result.findings.map((finding) => {
              const cfg = SEVERITY_CONFIG[finding.severity];
              const SevIcon = cfg.Icon;
              return (
                <div
                  key={finding.id}
                  className={`shield-card ${cfg.bg} rounded-2xl p-5 flex items-start gap-3.5`}
                >
                  <div className="shield-icon-tile w-10 h-10 rounded-xl flex items-center justify-center shrink-0">
                    <SevIcon className="w-5 h-5 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-semibold text-[#141413]/75 dark:text-[#F4EFE6]/75">
                      {cfg.label} · +{finding.points} risk points
                    </div>
                    <h4 className="font-semibold text-base text-[#141413] dark:text-[#F4EFE6] mt-0.5">
                      {finding.title}
                    </h4>
                    <p className="text-sm text-[#141413]/80 dark:text-[#F4EFE6]/80 mt-1.5 leading-relaxed">
                      {finding.explanation}
                    </p>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
};

const THREAT_CONTEXT_STYLES: Record<
  RiskLevel,
  { cardBg: string; Icon: React.ComponentType<{ className?: string }>; iconColor: string }
> = {
  DANGEROUS: {
    cardBg: 'bg-[#FCE1EE] dark:bg-[#3E1D2B]',
    Icon: ShieldAlert,
    iconColor: 'text-[#BE123C] dark:text-[#FECDD3]',
  },
  SUSPICIOUS: {
    cardBg: 'bg-[#FDF09E] dark:bg-[#3A3118]',
    Icon: TriangleAlert,
    iconColor: 'text-[#B45309] dark:text-[#FDE68A]',
  },
  LOW_RISK: {
    cardBg: 'bg-[#D9F7E8] dark:bg-[#1A3327]',
    Icon: ShieldCheck,
    iconColor: 'text-[#15803D] dark:text-[#A7F3D0]',
  },
};

const RULE_STATUS_UI: Record<
  RuleStatus,
  {
    label: string;
    badgeBg: string;
    Icon: React.ComponentType<{ className?: string }>;
    iconColor: string;
  }
> = {
  FAILED: {
    label: 'Failed',
    badgeBg: 'bg-[#FCE1EE] text-[#881337] dark:bg-[#3E1D2B] dark:text-[#FECDD3]',
    Icon: ShieldAlert,
    iconColor: 'text-[#BE123C] dark:text-[#FECDD3]',
  },
  WARNING: {
    label: 'Warning',
    badgeBg: 'bg-[#FDF09E] text-[#78350F] dark:bg-[#3A3118] dark:text-[#FDE68A]',
    Icon: TriangleAlert,
    iconColor: 'text-[#B45309] dark:text-[#FDE68A]',
  },
  PASSED: {
    label: 'Passed',
    badgeBg: 'bg-[#D9F7E8] text-[#14532D] dark:bg-[#1A3327] dark:text-[#A7F3D0]',
    Icon: CheckCircle2,
    iconColor: 'text-[#15803D] dark:text-[#A7F3D0]',
  },
};

const ThreatContextCard: React.FC<{
  riskLevel: RiskLevel;
  context: AnalysisResult['threatContext'];
  ruleResults: RuleResult[];
  checksExpanded: boolean;
  onToggleChecksExpanded: () => void;
}> = ({ riskLevel, context, ruleResults, checksExpanded, onToggleChecksExpanded }) => {
  const style = THREAT_CONTEXT_STYLES[riskLevel];
  const ContextIcon = style.Icon;
  const flaggedRules = ruleResults.filter((r) => r.status !== 'PASSED');
  const passedRules = ruleResults.filter((r) => r.status === 'PASSED');
  const visibleRules = checksExpanded ? ruleResults : flaggedRules;

  return (
    <section
      aria-labelledby="threat-context-heading"
      className={`shield-card ${style.cardBg} rounded-2xl p-6 space-y-4`}
    >
      <div className="flex items-start gap-4">
        <div className="shield-icon-tile w-11 h-11 rounded-xl flex items-center justify-center shrink-0">
          <ContextIcon className={`w-5 h-5 ${style.iconColor}`} aria-hidden="true" />
        </div>
        <div className="space-y-1.5 min-w-0">
          <div className="text-xs font-semibold text-[#141413]/70 dark:text-[#F4EFE6]/70">
            Why this scan scored this way
          </div>
          <h3
            id="threat-context-heading"
            className="font-editorial text-xl sm:text-2xl font-semibold text-[#141413] dark:text-[#F4EFE6]"
          >
            {context.headline}
          </h3>
          <p className="text-sm sm:text-base text-[#141413]/90 dark:text-[#F4EFE6]/90 leading-relaxed">
            {context.whyFlagged}
          </p>
        </div>
      </div>

      {/* Checks Performed List */}
      {ruleResults.length > 0 && (
        <div className="rounded-xl border border-[#141413]/20 dark:border-white/15 bg-white/85 dark:bg-[#18161D] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-bold text-[#141413]/85 dark:text-[#F4EFE6]/85">
              Checks performed ({ruleResults.length})
            </div>
            {passedRules.length > 0 && (
              <button
                type="button"
                aria-expanded={checksExpanded}
                onClick={onToggleChecksExpanded}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full border border-[#141413]/25 dark:border-white/25 bg-[#FDF9EE] dark:bg-[#24212C] text-xs font-semibold text-[#141413] dark:text-[#F4EFE6] hover:bg-[#FDF09E] dark:hover:bg-[#3A3118] transition-colors min-h-[36px]"
              >
                <span>
                  {checksExpanded
                    ? `Hide passed checks (${passedRules.length})`
                    : `Show all checks (${passedRules.length} passed)`}
                </span>
                {checksExpanded ? (
                  <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                )}
              </button>
            )}
          </div>

          {visibleRules.length > 0 ? (
            <ul className="divide-y divide-[#141413]/10 dark:divide-white/10">
              {visibleRules.map((rule) => {
                const statusStyle = RULE_STATUS_UI[rule.status];
                const StatusIcon = statusStyle.Icon;
                return (
                  <li key={rule.ruleId} className="py-2.5 first:pt-1 last:pb-1 flex items-start gap-3">
                    <StatusIcon
                      className={`w-4 h-4 shrink-0 mt-0.5 ${statusStyle.iconColor}`}
                      aria-hidden="true"
                    />
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-sm text-[#141413] dark:text-[#F4EFE6]">
                          {rule.title}
                        </span>
                        <span
                          className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-bold ${statusStyle.badgeBg}`}
                        >
                          {statusStyle.label}
                          {rule.penalty > 0 ? ` (+${rule.penalty})` : ''}
                        </span>
                      </div>
                      <p className="text-xs sm:text-sm text-[#141413]/80 dark:text-[#F4EFE6]/80 leading-relaxed">
                        {rule.explanation}
                      </p>
                    </div>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="text-xs sm:text-sm text-[#141413]/75 dark:text-[#F4EFE6]/75">
              {ShieldWording.NO_KNOWN_THREATS} Expand above to inspect all {passedRules.length} checks performed.
            </p>
          )}
        </div>
      )}

      {context.actionableAdvice.length > 0 && (
        <div className="rounded-xl border border-[#141413]/20 dark:border-white/15 bg-white/85 dark:bg-[#18161D] p-4 space-y-2.5">
          <div className="text-xs font-bold text-[#141413]/80 dark:text-[#F4EFE6]/80">
            What you should do
          </div>
          <ul className="space-y-2">
            {context.actionableAdvice.map((step, idx) => (
              <li
                key={step}
                className="flex items-start gap-2.5 text-sm text-[#141413] dark:text-[#F4EFE6] leading-relaxed"
              >
                <span className="font-bold tabular-nums text-[#141413]/70 dark:text-[#F4EFE6]/70 shrink-0">
                  {idx + 1}.
                </span>
                <span>{step}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
};

interface CategoryBreakdownProps {
  result: AnalysisResult;
  onReanalyzeWifiEnv?: (env: WifiEnvironmentScan) => void;
}

const SIGNAL_OPTIONS: { label: string; rating: SignalRating; rssi: number | null; evilTwin: boolean; mismatch: boolean }[] = [
  { label: 'Excellent (-48 dBm)', rating: 'EXCELLENT', rssi: -48, evilTwin: false, mismatch: false },
  { label: 'Weak (-82 dBm)', rating: 'WEAK', rssi: -82, evilTwin: false, mismatch: false },
  { label: 'Not in range', rating: 'NOT_IN_RANGE', rssi: null, evilTwin: false, mismatch: false },
  { label: 'Evil-twin BSSID conflict', rating: 'EXCELLENT', rssi: -42, evilTwin: true, mismatch: false },
  { label: 'Security mismatch (Open nearby)', rating: 'GOOD', rssi: -58, evilTwin: false, mismatch: true },
];

const CategoryBreakdownCard: React.FC<CategoryBreakdownProps> = ({
  result,
  onReanalyzeWifiEnv,
}) => {
  const { parsed, wifiEnvironment } = result;

  if (parsed.kind === 'PAYMENT') {
    const rows: [string, string][] = [
      ['Payee UPI ID (pa)', parsed.payeeAddress ?? 'Missing'],
      ['Payee Name (pn)', parsed.payeeName ?? 'Not provided'],
      [
        'Amount (am)',
        parsed.amount ? `${parsed.currency ?? 'INR'} ${parsed.amount}` : 'Open amount (user enters)',
      ],
      ['Currency (cu)', parsed.currency ?? 'Not specified'],
      ['Transaction Note (tn)', parsed.note ?? 'None'],
      ['Merchant Code (mc)', parsed.merchantCode ?? 'None'],
      ...Object.entries(parsed.extraParams).map(
        ([k, v]): [string, string] => [`Param (${k})`, v],
      ),
    ];

    return (
      <div className="shield-card rounded-2xl bg-[#EAD9FA] dark:bg-[#272036] p-6 space-y-4">
        <h3 className="font-editorial text-xl font-semibold text-[#141413] dark:text-[#F4EFE6]">
          Parsed UPI Payment Details
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {rows.map(([label, val]) => (
            <div
              key={label}
              className="rounded-xl border border-[#141413]/20 dark:border-white/15 bg-white/85 dark:bg-[#18161D] p-3.5"
            >
              <div className="text-xs text-[#141413]/65 dark:text-[#F4EFE6]/65">{label}</div>
              <div className="font-semibold text-sm text-[#141413] dark:text-[#F4EFE6] mt-0.5 break-all">
                {val}
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (parsed.kind === 'WIFI') {
    const rows: [string, string][] = [
      ['Network Name (SSID)', parsed.ssid ?? 'Missing'],
      ['Security Type', parsed.securityType],
      ['Password Present', parsed.hasPassword ? 'Yes (hidden)' : 'No password'],
      ['Hidden SSID Flag', parsed.isHidden ? 'Yes (Hidden)' : 'No (Broadcast)'],
    ];

    return (
      <div className="shield-card rounded-2xl bg-[#DCEBFE] dark:bg-[#1E2E42] p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-editorial text-xl font-semibold text-[#141413] dark:text-[#F4EFE6]">
            Parsed Wi-Fi Configuration & Signal Check
          </h3>
          <span className="text-xs font-medium text-[#141413]/75 dark:text-[#F4EFE6]/75">
            Signal: {wifiEnvironment?.signalRating ?? 'UNAVAILABLE'}
            {wifiEnvironment?.rssiDbm !== null && wifiEnvironment?.rssiDbm !== undefined
              ? ` (${wifiEnvironment.rssiDbm} dBm)`
              : ''}
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {rows.map(([label, val]) => (
            <div
              key={label}
              className="rounded-xl border border-[#141413]/20 dark:border-white/15 bg-white/85 dark:bg-[#18161D] p-3.5"
            >
              <div className="text-xs text-[#141413]/65 dark:text-[#F4EFE6]/65">{label}</div>
              <div className="font-semibold text-sm text-[#141413] dark:text-[#F4EFE6] mt-0.5 break-all">
                {val}
              </div>
            </div>
          ))}
        </div>

        {wifiEnvironment && (
          <div className="rounded-xl border border-[#141413]/20 dark:border-white/15 bg-white/85 dark:bg-[#18161D] p-4 space-y-3">
            <div className="flex items-start gap-3">
              {wifiEnvironment.signalRating === 'NOT_IN_RANGE' ||
              wifiEnvironment.signalRating === 'UNAVAILABLE' ? (
                <WifiOff className="w-5 h-5 shrink-0 mt-0.5 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
              ) : (
                <Wifi className="w-5 h-5 shrink-0 mt-0.5 text-[#15803D]" aria-hidden="true" />
              )}
              <div className="text-sm text-[#141413] dark:text-[#F4EFE6]">
                <span className="font-semibold">Nearby Radio Inspection: </span>
                <span>{wifiEnvironment.note}</span>
              </div>
            </div>

            {onReanalyzeWifiEnv && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <span className="text-xs font-medium text-[#141413]/70 dark:text-[#F4EFE6]/70">
                  Simulate nearby Wi-Fi scan:
                </span>
                {SIGNAL_OPTIONS.map((opt) => (
                  <button
                    key={opt.label}
                    type="button"
                    onClick={() =>
                      onReanalyzeWifiEnv({
                        rssiDbm: opt.rssi,
                        signalRating: opt.rating,
                        evilTwinDetected: opt.evilTwin,
                        nearbySecurityMismatch: opt.mismatch,
                        permissionGranted: true,
                        note: `Simulated nearby scan result: ${opt.label}`,
                      })
                    }
                    className="px-3 py-1.5 rounded-lg border border-[#141413]/25 dark:border-white/25 bg-[#FDF9EE] dark:bg-[#24212C] text-xs font-semibold text-[#141413] dark:text-[#F4EFE6] hover:bg-[#FDF09E] dark:hover:bg-[#3A3118] transition-colors min-h-[36px]"
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  if (parsed.kind === 'URL') {
    const rows: [string, string][] = [
      ['Protocol', parsed.protocol.toUpperCase()],
      ['Host Domain', parsed.host],
      ['Path', parsed.pathname || '/'],
      ['Query Parameters', Object.keys(parsed.queryParams).length.toString()],
    ];
    return (
      <div className="shield-card rounded-2xl bg-[#EAD9FA] dark:bg-[#272036] p-6 space-y-4">
        <h3 className="font-editorial text-xl font-semibold text-[#141413] dark:text-[#F4EFE6]">
          Parsed Link Breakdown
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {rows.map(([label, val]) => (
            <div
              key={label}
              className="rounded-xl border border-[#141413]/20 dark:border-white/15 bg-white/85 dark:bg-[#18161D] p-3.5"
            >
              <div className="text-xs text-[#141413]/65 dark:text-[#F4EFE6]/65">{label}</div>
              <div className="font-semibold text-sm font-mono-code text-[#141413] dark:text-[#F4EFE6] mt-0.5 break-all">
                {val}
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="shield-card rounded-2xl bg-[#EAD9FA] dark:bg-[#272036] p-6 space-y-4">
      <h3 className="font-editorial text-xl font-semibold text-[#141413] dark:text-[#F4EFE6]">
        Parsed Content ({parsed.subtype})
      </h3>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {Object.entries(parsed.fields).map(([label, val]) => (
          <div
            key={label}
            className="rounded-xl border border-[#141413]/20 dark:border-white/15 bg-white/85 dark:bg-[#18161D] p-3.5"
          >
            <div className="text-xs text-[#141413]/65 dark:text-[#F4EFE6]/65">{label}</div>
            <div className="font-semibold text-sm text-[#141413] dark:text-[#F4EFE6] mt-0.5 break-all">
              {val}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
