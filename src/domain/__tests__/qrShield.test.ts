import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzeQrCode } from '../analyzeQr';
import { analyzePaymentQr, parsePaymentQr } from '../analyzers/paymentAnalyzer';
import {
  UrlShortenerRule,
  UserContentHostingRule,
  parseUrlQr,
} from '../analyzers/urlAndOtherAnalyzer';
import { matchUserContentPlatform } from '../analyzers/userContentPlatforms';
import { analyzeWifiQr } from '../analyzers/wifiAnalyzer';
import { PenaltyWeights, RiskThresholds, ShieldWording } from '../constants';
import { AnalysisResult, RiskLevel } from '../models';
import {
  calculateSafetyScore,
  classifyQr,
  determineActionAvailability,
  determineRiskLevel,
  filterHistoryResults,
  isScoreBlocked,
  mapToFamilyVerdict,
} from '../useCases';

test('score never displays 0% across empty findings and clean QR payloads', () => {
  assert.equal(calculateSafetyScore([]), RiskThresholds.MIN_DISPLAYED_SCORE);
  assert.equal(RiskThresholds.MIN_DISPLAYED_SCORE, 5);

  const cleanPayment = analyzeQrCode('upi://pay?pa=tea@okicici&pn=Tea%20Shop', 'CAMERA');
  assert.equal(cleanPayment.threatScore, 5);
  assert.equal(cleanPayment.riskLevel, 'LOW_RISK');

  const cleanWifi = analyzeQrCode('WIFI:T:WPA3;S:OfficeNet;P:StrongPass123;;', 'CAMERA', {
    rssiDbm: -48,
    signalRating: 'EXCELLENT',
    nearbySecurityMismatch: false,
    evilTwinDetected: false,
    permissionGranted: true,
    note: 'Verified nearby scan',
  });
  assert.equal(cleanWifi.threatScore, 5);
  assert.equal(cleanWifi.riskLevel, 'LOW_RISK');

  const cleanUrl = analyzeQrCode('https://example.org', 'CAMERA');
  assert.equal(cleanUrl.threatScore, 5);
  assert.equal(cleanUrl.riskLevel, 'LOW_RISK');
  assert.ok(!cleanUrl.threatContext.whyFlagged.includes('0%'));
});

test('49% score enables Open action while 50% score disables it', () => {
  assert.equal(isScoreBlocked(49), false);
  assert.equal(isScoreBlocked(50), true);

  assert.equal(determineRiskLevel(49), 'SUSPICIOUS');
  assert.equal(determineRiskLevel(50), 'DANGEROUS');

  const at49 = determineActionAvailability('OTHER', 49);
  assert.equal(at49.actionLabel, 'Open link');
  assert.equal(at49.isAllowed, true);
  assert.equal(at49.blockedReason, null);

  const at50 = determineActionAvailability('OTHER', 50);
  assert.equal(at50.actionLabel, 'Open link');
  assert.equal(at50.isAllowed, false);
  assert.ok(at50.blockedReason?.includes('50%'));

  const at51 = determineActionAvailability('PAYMENT', 51);
  assert.equal(at51.isAllowed, false);
});

test('github.com is flagged as a user-content platform with extra download and credential penalties', () => {
  const repoResult = analyzeQrCode('https://github.com/vinitgadiya19-lang/Qr-Scan', 'UPLOAD');
  assert.equal(repoResult.category, 'OTHER');
  assert.equal(repoResult.riskLevel, 'LOW_RISK');
  assert.equal(repoResult.threatScore, PenaltyWeights.PLATFORM_BASE);
  assert.equal(repoResult.actionAvailability.isAllowed, true);
  assert.ok(
    repoResult.ruleResults.some(
      (rule) => rule.ruleId === 'url_user_content_platform' && rule.status === 'WARNING',
    ),
  );
  assert.ok(repoResult.threatContext.actionableAdvice.some((tip) => tip.includes('GitHub')));

  const releaseApk = UserContentHostingRule.evaluate(
    parseUrlQr('https://github.com/org/repo/releases/download/v1/x.apk'),
  );
  assert.ok(releaseApk);
  assert.equal(
    releaseApk.points,
    PenaltyWeights.PLATFORM_BASE + PenaltyWeights.PLATFORM_DOWNLOAD,
  );
});

test('github.com.evil.xyz is NOT treated as GitHub', () => {
  const host = 'github.com.evil.xyz';
  assert.equal(matchUserContentPlatform(host), null);

  const finding = UserContentHostingRule.evaluate(parseUrlQr(`https://${host}/login`));
  assert.equal(finding, null);
});

test('bit.ly is flagged as a URL shortener', () => {
  const parsed = parseUrlQr('https://bit.ly/3xyz');
  const finding = UrlShortenerRule.evaluate(parsed);
  assert.ok(finding);
  assert.equal(finding.id, 'url_shortener');
  assert.equal(finding.points, PenaltyWeights.URL_SHORTENER);

  const fullResult = analyzeQrCode('https://bit.ly/3xyz', 'SAMPLE');
  assert.equal(fullResult.riskLevel, 'SUSPICIOUS');
  assert.equal(fullResult.threatScore, PenaltyWeights.URL_SHORTENER);
  assert.ok(
    fullResult.ruleResults.some(
      (rule) => rule.ruleId === 'url_shortener' && rule.status === 'WARNING',
    ),
  );
});

test('Family Mode maps each risk level to the right verdict color tone', () => {
  const base = analyzeQrCode('https://example.com', 'SAMPLE');

  const cases: { riskLevel: RiskLevel; score: number; expectedTone: 'GREEN' | 'YELLOW' | 'RED' }[] = [
    { riskLevel: 'LOW_RISK', score: 5, expectedTone: 'GREEN' },
    { riskLevel: 'SUSPICIOUS', score: 35, expectedTone: 'YELLOW' },
    { riskLevel: 'DANGEROUS', score: 75, expectedTone: 'RED' },
  ];

  for (const item of cases) {
    const sample: AnalysisResult = {
      ...base,
      riskLevel: item.riskLevel,
      threatScore: item.score,
    };
    const verdict = mapToFamilyVerdict(sample);
    assert.equal(verdict.tone, item.expectedTone);
  }
});

test('QR classification, payment parsing, Wi-Fi inspection, and camera-only sticker advice behave consistently', () => {
  assert.equal(classifyQr('upi://pay?pa=cafe@okicici'), 'PAYMENT');
  assert.equal(classifyQr('WIFI:T:WPA;S:CafeNet;P:secret;;'), 'WIFI');
  assert.equal(classifyQr('https://example.com'), 'OTHER');

  const payment = parsePaymentQr(
    'upi://pay?pa=tea@okicici&pn=Chai%20Point&am=120&cu=INR&tn=Latte&mc=5814',
  );
  assert.equal(payment.payeeAddress, 'tea@okicici');
  assert.equal(payment.payeeName, 'Chai Point');
  assert.equal(payment.numericAmount, 120);
  assert.equal(payment.isMalformed, false);

  const scamUpi = analyzePaymentQr(
    'upi://pay?pa=fastcash@unknown&pn=Prize&am=15000&tn=Claim%20reward%20now',
  );
  assert.ok(scamUpi.findings.some((f) => f.id === 'upi_scam_note_keywords'));

  const rogueWifi = analyzeWifiQr('WIFI:T:nopass;S:Airport_Free_Guest;P:;;', {
    rssiDbm: -41,
    signalRating: 'EXCELLENT',
    nearbySecurityMismatch: false,
    evilTwinDetected: true,
    permissionGranted: true,
    note: '2 BSSIDs detected',
  });
  assert.ok(rogueWifi.findings.some((f) => f.id === 'wifi_open_network'));
  assert.ok(rogueWifi.findings.some((f) => f.id === 'wifi_evil_twin'));

  const camResult = analyzeQrCode('https://example.com', 'CAMERA');
  const uploadResult = analyzeQrCode('https://example.com', 'UPLOAD');
  assert.ok(camResult.threatContext.actionableAdvice.includes(ShieldWording.PHYSICAL_STICKER_TIP));
  assert.ok(!uploadResult.threatContext.actionableAdvice.includes(ShieldWording.PHYSICAL_STICKER_TIP));

  const filtered = filterHistoryResults([camResult, uploadResult], 'example.com', 'OTHER', 'LOW_RISK');
  assert.equal(filtered.length, 2);
});
