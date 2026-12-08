import { AnalysisResult, AppSettings } from '../domain/models';

const HISTORY_KEY = 'qr_shield_history_v1';
const SETTINGS_KEY = 'qr_shield_settings_v1';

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
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function saveSettings(settings: AppSettings): void {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export function loadHistory(retentionDays: number): AnalysisResult[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const items = JSON.parse(raw) as AnalysisResult[];
    if (!Array.isArray(items)) return [];
    if (retentionDays <= 0) return items;
    const cutoff = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
    const pruned = items.filter((item) => item.timestamp >= cutoff);
    if (pruned.length !== items.length) {
      saveHistory(pruned);
    }
    return pruned;
  } catch {
    return [];
  }
}

export function saveHistory(items: AnalysisResult[]): void {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 200)));
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export function triggerHapticFeedback(enabled: boolean, pattern: 'light' | 'alert'): void {
  if (!enabled || typeof navigator === 'undefined' || !('vibrate' in navigator)) return;
  try {
    navigator.vibrate(pattern === 'alert' ? [30, 40, 60] : 18);
  } catch {
    // No-op on unsupported browsers
  }
}
