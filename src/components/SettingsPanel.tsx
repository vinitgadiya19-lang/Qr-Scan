import React from 'react';
import { Moon, RotateCcw, Shield, Sun, Users, Vibrate } from 'lucide-react';
import { AppSettings } from '../domain/models';

interface SettingsPanelProps {
  settings: AppSettings;
  onUpdateSettings: (next: AppSettings) => void;
  onShowOnboarding: () => void;
}

export const SettingsPanel: React.FC<SettingsPanelProps> = ({
  settings,
  onUpdateSettings,
  onShowOnboarding,
}) => {
  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h2 className="font-editorial text-3xl font-semibold text-[#141413] dark:text-[#F4EFE6]">
          Settings & privacy
        </h2>
        <p className="text-sm text-[#141413]/75 dark:text-[#F4EFE6]/75 mt-1">
          All preferences are stored locally on your device. QR Shield runs offline by default.
        </p>
      </div>

      <div className="space-y-4">
        {/* Theme */}
        <div className="shield-card rounded-2xl bg-[#FFF9D6] dark:bg-[#232018] p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="shield-icon-tile w-11 h-11 rounded-xl flex items-center justify-center shrink-0">
              {settings.theme === 'dark' ? (
                <Moon className="w-5 h-5 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
              ) : (
                <Sun className="w-5 h-5 text-[#141413]" aria-hidden="true" />
              )}
            </div>
            <div>
              <h3 className="font-semibold text-base text-[#141413] dark:text-[#F4EFE6]">
                Appearance theme
              </h3>
              <p className="text-xs text-[#141413]/70 dark:text-[#F4EFE6]/70">
                Switch between warm editorial light and dark mode
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {(['light', 'dark'] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => onUpdateSettings({ ...settings, theme: mode })}
                className={`px-4 py-2 rounded-full text-xs font-bold border-[1.5px] border-[#141413] dark:border-white/30 min-h-[44px] capitalize ${
                  settings.theme === mode
                    ? 'bg-[#FF4081] text-white'
                    : 'bg-white dark:bg-[#18161D] text-[#141413] dark:text-[#F4EFE6]'
                }`}
              >
                {mode}
              </button>
            ))}
          </div>
        </div>

        {/* Family Mode Default */}
        <div className="shield-card rounded-2xl bg-[#EAD9FA] dark:bg-[#272036] p-5 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="shield-icon-tile w-11 h-11 rounded-xl flex items-center justify-center shrink-0">
              <Users className="w-5 h-5 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
            </div>
            <div>
              <h3 className="font-semibold text-base text-[#141413] dark:text-[#F4EFE6]">
                Default to Family Mode
              </h3>
              <p className="text-xs text-[#141413]/75 dark:text-[#F4EFE6]/75">
                Show one plain-language Green, Yellow, or Red card instead of technical findings
              </p>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={settings.familyModeDefault}
            onClick={() =>
              onUpdateSettings({
                ...settings,
                familyModeDefault: !settings.familyModeDefault,
              })
            }
            className={`px-5 py-2 rounded-full text-xs font-bold border-[1.5px] border-[#141413] dark:border-white/30 min-h-[44px] shrink-0 ${
              settings.familyModeDefault
                ? 'bg-[#15803D] text-white'
                : 'bg-white dark:bg-[#18161D] text-[#141413] dark:text-[#F4EFE6]'
            }`}
          >
            {settings.familyModeDefault ? 'On' : 'Off'}
          </button>
        </div>

        {/* Haptic Feedback */}
        <div className="shield-card rounded-2xl bg-[#D9F7E8] dark:bg-[#1A3327] p-5 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="shield-icon-tile w-11 h-11 rounded-xl flex items-center justify-center shrink-0">
              <Vibrate className="w-5 h-5 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
            </div>
            <div>
              <h3 className="font-semibold text-base text-[#141413] dark:text-[#F4EFE6]">
                Haptic feedback
              </h3>
              <p className="text-xs text-[#141413]/75 dark:text-[#F4EFE6]/75">
                Distinct vibration pulse when a dangerous QR is detected
              </p>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={settings.hapticFeedback}
            onClick={() =>
              onUpdateSettings({ ...settings, hapticFeedback: !settings.hapticFeedback })
            }
            className={`px-5 py-2 rounded-full text-xs font-bold border-[1.5px] border-[#141413] dark:border-white/30 min-h-[44px] shrink-0 ${
              settings.hapticFeedback
                ? 'bg-[#15803D] text-white'
                : 'bg-white dark:bg-[#18161D] text-[#141413] dark:text-[#F4EFE6]'
            }`}
          >
            {settings.hapticFeedback ? 'On' : 'Off'}
          </button>
        </div>

        {/* History Retention */}
        <div className="shield-card rounded-2xl bg-[#DCEBFE] dark:bg-[#1E2E42] p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="shield-icon-tile w-11 h-11 rounded-xl flex items-center justify-center shrink-0">
              <Shield className="w-5 h-5 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
            </div>
            <div>
              <h3 className="font-semibold text-base text-[#141413] dark:text-[#F4EFE6]">
                History retention
              </h3>
              <p className="text-xs text-[#141413]/75 dark:text-[#F4EFE6]/75">
                Automatically prune old local scan records
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {([7, 30, 90, 0] as const).map((days) => (
              <button
                key={days}
                type="button"
                onClick={() => onUpdateSettings({ ...settings, historyRetentionDays: days })}
                className={`px-3.5 py-2 rounded-lg text-xs font-bold border-[1.5px] border-[#141413] dark:border-white/30 min-h-[40px] ${
                  settings.historyRetentionDays === days
                    ? 'bg-[#141413] text-white dark:bg-[#F4EFE6] dark:text-[#141413]'
                    : 'bg-white dark:bg-[#18161D] text-[#141413] dark:text-[#F4EFE6]'
                }`}
              >
                {days === 0 ? 'Keep all' : `${days} days`}
              </button>
            ))}
          </div>
        </div>

        {/* Replay Onboarding */}
        <div className="pt-2">
          <button
            type="button"
            onClick={onShowOnboarding}
            className="shield-pill-btn bg-white dark:bg-[#24212C] text-[#141413] dark:text-[#F4EFE6] px-5 py-2.5 rounded-full text-sm font-semibold inline-flex items-center gap-2 min-h-[44px]"
          >
            <RotateCcw className="w-4 h-4" aria-hidden="true" />
            <span>Show quick start guide</span>
          </button>
        </div>
      </div>
    </div>
  );
};
