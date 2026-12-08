import {
  AnalysisResult,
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
  let summary = trimmed;
  let parsed: AnalysisResult['parsed'];
  let resolvedWifiEnv: WifiEnvironmentScan | undefined;

  if (category === 'PAYMENT') {
    const res = analyzePaymentQr(trimmed);
    parsed = res.parsed;
    findings = res.findings;
    summary = res.summary;
  } else if (category === 'WIFI') {
    const res = analyzeWifiQr(trimmed, wifiEnvironment);
    parsed = res.parsed;
    findings = res.findings;
    summary = res.summary;
    resolvedWifiEnv = res.wifiEnvironment;
  } else {
    const res = analyzeOtherQr(trimmed);
    parsed = res.parsed;
    findings = res.findings;
    summary = res.summary;
  }

  const threatScore = calculateSafetyScore(findings);
  const riskLevel = determineRiskLevel(threatScore);
  const threatContext = buildThreatContext(category, riskLevel, threatScore, findings);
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
    threatContext,
    actionAvailability,
    wifiEnvironment: resolvedWifiEnv,
    source,
  };
}
