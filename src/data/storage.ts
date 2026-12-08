import { analyzeQrCode } from '../domain/analyzeQr';
import { AnalysisResult, AppSettings, ScanSource } from '../domain/models';

const HISTORY_KEY = 'qr_shield_history_v1';
const SETTINGS_KEY = 'qr_shield_settings_v1';

interface StoredAnalysisResult extends Omit<AnalysisResult, 'riskLevel' | 'source'> {
  riskLevel: AnalysisResult['riskLevel'] | 'SAFE';
  source?: ScanSource | 'GALLERY';
}

export const DEFAULT_SETTINGS: AppSettings = {
  theme: 'light',
  familyModeDefault: false,
  hapticFeedback: true,
  historyRetentionDays: 30,
  optInOnlineCheck: false,
  onboardingCompleted: false,
};

export function loadSettings(): AppSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<AppSettings>;
    return { ...DEFAULT_SETTINGS, ...parsed };
  } catch (err) {
    console.warn('Failed to load QR Shield settings; using defaults:', err);
    return DEFAULT_SETTINGS;
  }
}

export function saveSettings(settings: AppSettings): void {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
  } catch (err) {
    console.warn('Failed to persist QR Shield settings:', err);
  }
}

function normalizeLegacySource(rawSource: StoredAnalysisResult['source']): ScanSource {
  if (rawSource === 'CAMERA') return 'CAMERA';
  if (rawSource === 'GALLERY' || rawSource === 'UPLOAD') return 'UPLOAD';
  return 'SAMPLE';
}

export function loadHistory(retentionDays: number): AnalysisResult[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const items = JSON.parse(raw) as StoredAnalysisResult[];
    if (!Array.isArray(items)) return [];

    const cutoff = retentionDays > 0 ? Date.now() - retentionDays * 24 * 60 * 60 * 1000 : 0;
    let migratedAny = false;

    const migrated = items
      .filter((item) => retentionDays <= 0 || item.timestamp >= cutoff)
      .map((item): AnalysisResult => {
        const source = normalizeLegacySource(item.source);
        if (
          !Array.isArray(item.ruleResults) ||
          item.riskLevel === 'SAFE' ||
          item.source === 'GALLERY'
        ) {
          migratedAny = true;
          const recomputed = analyzeQrCode(item.rawContent, source, item.wifiEnvironment);
          return { ...recomputed, id: item.id, timestamp: item.timestamp };
        }
        return { ...item, riskLevel: item.riskLevel, source };
      });

    if (migratedAny || migrated.length !== items.length) {
      saveHistory(migrated);
    }
    return migrated;
  } catch (err) {
    console.warn('Failed to load QR Shield scan history:', err);
    return [];
  }
}

export function saveHistory(items: AnalysisResult[]): void {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 200)));
  } catch (err) {
    console.warn('Failed to persist QR Shield scan history:', err);
  }
}

export function triggerHapticFeedback(enabled: boolean, pattern: 'light' | 'alert'): void {
  if (!enabled || typeof navigator === 'undefined' || !('vibrate' in navigator)) return;
  try {
    navigator.vibrate(pattern === 'alert' ? [30, 40, 60] : 18);
  } catch (err) {
    console.warn('Haptic feedback unavailable in this browser:', err);
  }
}
