export const RiskThresholds = {
  SAFE_MAX: 24,
  SUSPICIOUS_MAX: 49,
  DANGEROUS_MIN: 50,
  MAX_SCORE: 100,
} as const;

export type QrCategory = 'PAYMENT' | 'WIFI' | 'OTHER';

export type RiskLevel = 'SAFE' | 'SUSPICIOUS' | 'DANGEROUS';

export type FindingSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type ScanSource = 'CAMERA' | 'GALLERY' | 'SAMPLE';

export interface ThreatFinding {
  id: string;
  title: string;
  explanation: string;
  severity: FindingSeverity;
  points: number;
}

export interface PaymentQrData {
  kind: 'PAYMENT';
  raw: string;
  payeeAddress: string | null;
  payeeName: string | null;
  amount: string | null;
  numericAmount: number | null;
  currency: string | null;
  note: string | null;
  merchantCode: string | null;
  extraParams: Record<string, string>;
  isMalformed: boolean;
}

export type WifiSecurityType = 'WPA' | 'WPA2' | 'WPA3' | 'WEP' | 'NOPASS' | 'UNKNOWN';

export interface WifiQrData {
  kind: 'WIFI';
  raw: string;
  ssid: string | null;
  securityType: WifiSecurityType;
  hasPassword: boolean;
  isHidden: boolean;
  isMalformed: boolean;
}

export interface UrlQrData {
  kind: 'URL';
  raw: string;
  normalizedUrl: string;
  protocol: string;
  host: string;
  pathname: string;
  queryParams: Record<string, string>;
}

export type GenericSubtype = 'SMS' | 'PHONE' | 'EMAIL' | 'VCARD' | 'GEO' | 'TEXT';

export interface GenericQrData {
  kind: 'GENERIC';
  raw: string;
  subtype: GenericSubtype;
  fields: Record<string, string>;
}

export type ParsedQrContent = PaymentQrData | WifiQrData | UrlQrData | GenericQrData;

export type SignalRating =
  | 'EXCELLENT'
  | 'GOOD'
  | 'FAIR'
  | 'WEAK'
  | 'NOT_IN_RANGE'
  | 'UNAVAILABLE';

export interface WifiEnvironmentScan {
  rssiDbm: number | null;
  signalRating: SignalRating;
  nearbySecurityMismatch: boolean;
  evilTwinDetected: boolean;
  permissionGranted: boolean;
  note: string;
}

export interface ActionAvailability {
  isAllowed: boolean;
  actionLabel: string;
  blockedReason: string | null;
}

export interface FamilyVerdict {
  tone: 'GREEN' | 'YELLOW' | 'RED';
  headline: string;
  sentence: string;
  spokenText: string;
}

export interface ThreatContext {
  headline: string;
  whyFlagged: string;
  actionableAdvice: string[];
}

export interface AnalysisResult {
  id: string;
  timestamp: number;
  category: QrCategory;
  rawContent: string;
  summary: string;
  parsed: ParsedQrContent;
  threatScore: number;
  riskLevel: RiskLevel;
  findings: ThreatFinding[];
  threatContext: ThreatContext;
  actionAvailability: ActionAvailability;
  wifiEnvironment?: WifiEnvironmentScan;
  source: ScanSource;
}

export interface AppSettings {
  theme: 'light' | 'dark';
  familyModeDefault: boolean;
  hapticFeedback: boolean;
  historyRetentionDays: 7 | 30 | 90 | 0;
  optInOnlineCheck: boolean;
  onboardingCompleted: boolean;
}

export interface ThreatRule<T> {
  readonly id: string;
  evaluate(data: T, context?: WifiEnvironmentScan): ThreatFinding | null;
}
