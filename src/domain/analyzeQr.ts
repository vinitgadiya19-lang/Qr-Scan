import {
  AnalysisResult,
  RuleResult,
  ScanSource,
  ThreatFinding,
  WifiEnvironmentScan,
} from './models';
import {
  buildThreatContext,
  calculateSafetyScore,
  classifyQr,
  determineActionAvailability,
  determineRiskLevel,
  sortRuleResults,
} from './useCases';
import { analyzePaymentQr } from './analyzers/paymentAnalyzer';
import { analyzeOtherQr } from './analyzers/urlAndOtherAnalyzer';
import { analyzeWifiQr } from './analyzers/wifiAnalyzer';

export function analyzeQrCode(
  rawContent: string,
  source: ScanSource,
  wifiEnvironment?: WifiEnvironmentScan,
): AnalysisResult {
  const trimmed = rawContent.trim();
  const category = classifyQr(trimmed);

  let findings: ThreatFinding[] = [];
  let ruleResults: RuleResult[] = [];
  let summary = trimmed;
  let parsed: AnalysisResult['parsed'];
  let resolvedWifiEnv: WifiEnvironmentScan | undefined;

  if (category === 'PAYMENT') {
    const res = analyzePaymentQr(trimmed);
    parsed = res.parsed;
    findings = res.findings;
    ruleResults = res.ruleResults;
    summary = res.summary;
  } else if (category === 'WIFI') {
    const res = analyzeWifiQr(trimmed, wifiEnvironment);
    parsed = res.parsed;
    findings = res.findings;
    ruleResults = res.ruleResults;
    summary = res.summary;
    resolvedWifiEnv = res.wifiEnvironment;
  } else {
    const res = analyzeOtherQr(trimmed);
    parsed = res.parsed;
    findings = res.findings;
    ruleResults = res.ruleResults;
    summary = res.summary;
  }

  const sortedRules = sortRuleResults(ruleResults);
  const threatScore = calculateSafetyScore(findings);
  const riskLevel = determineRiskLevel(threatScore);
  const threatContext = buildThreatContext(
    category,
    riskLevel,
    threatScore,
    findings,
    sortedRules,
    source,
  );
  const actionAvailability = determineActionAvailability(category, threatScore);

  return {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: Date.now(),
    category,
    rawContent: trimmed,
    summary,
    parsed,
    threatScore,
    riskLevel,
    findings,
    ruleResults: sortedRules,
    threatContext,
    actionAvailability,
    wifiEnvironment: resolvedWifiEnv,
    source,
  };
}
