/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useState } from 'react';
import { ArrowRight, History, QrCode, Settings as SettingsIcon } from 'lucide-react';
import { HistoryPanel } from './components/HistoryPanel';
import { OnboardingBanner } from './components/OnboardingBanner';
import { SafetyScorecard } from './components/SafetyScorecard';
import { ScannerPanel } from './components/ScannerPanel';
import { SettingsPanel } from './components/SettingsPanel';
import {
  loadHistory,
  loadSettings,
  saveHistory,
  saveSettings,
  triggerHapticFeedback,
} from './data/storage';
import { analyzeQrCode } from './domain/analyzeQr';
import { AnalysisResult, AppSettings, ScanSource, WifiEnvironmentScan } from './domain/models';
import { isScoreBlocked } from './domain/useCases';

type AppTab = 'SCAN' | 'HISTORY' | 'SETTINGS';

export default function App() {
  const [settings, setSettings] = useState<AppSettings>(() => loadSettings());
  const [history, setHistory] = useState<AnalysisResult[]>(() =>
    loadHistory(settings.historyRetentionDays),
  );
  const [activeTab, setActiveTab] = useState<AppTab>('SCAN');
  const [activeResult, setActiveResult] = useState<AnalysisResult | null>(null);
  const [familyMode, setFamilyMode] = useState<boolean>(() => settings.familyModeDefault);
  const [checksExpanded, setChecksExpanded] = useState<boolean>(false);

  useEffect(() => {
    const root = document.documentElement;
    if (settings.theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    saveSettings(settings);
  }, [settings]);

  useEffect(() => {
    setHistory(loadHistory(settings.historyRetentionDays));
  }, [settings.historyRetentionDays]);

  const handleQrDecoded = useCallback(
    (rawContent: string, source: ScanSource, wifiEnv?: WifiEnvironmentScan) => {
      const analysis = analyzeQrCode(rawContent, source, wifiEnv);
      setActiveResult(analysis);
      setFamilyMode(settings.familyModeDefault);
      setChecksExpanded(false);
      setActiveTab('SCAN');

      triggerHapticFeedback(
        settings.hapticFeedback,
        isScoreBlocked(analysis.threatScore) ? 'alert' : 'light',
      );

      setHistory((prev) => {
        const next = [analysis, ...prev.filter((item) => item.id !== analysis.id)];
        saveHistory(next);
        return next;
      });
    },
    [settings.familyModeDefault, settings.hapticFeedback],
  );

  function handleReanalyzeWifi(env: WifiEnvironmentScan) {
    if (!activeResult) return;
    const updated = analyzeQrCode(activeResult.rawContent, activeResult.source, env);
    setActiveResult(updated);
    setHistory((prev) => {
      const next = prev.map((item) => (item.id === activeResult.id ? updated : item));
      saveHistory(next);
      return next;
    });
  }

  function handleDeleteHistoryItem(id: string) {
    setHistory((prev) => {
      const next = prev.filter((item) => item.id !== id);
      saveHistory(next);
      return next;
    });
  }

  function handleClearHistory() {
    setHistory([]);
    saveHistory([]);
  }

  return (
    <div className="min-h-screen bg-[#FDF9EE] dark:bg-[#141318] text-[#141413] dark:text-[#F4EFE6] transition-colors pb-24 md:pb-12">
      {/* Subtle warm radial atmosphere matching Hawa Saathi */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-0 h-80 bg-[radial-gradient(ellipse_at_top_left,rgba(255,205,218,0.32),transparent_65%)] dark:bg-[radial-gradient(ellipse_at_top_left,rgba(255,64,129,0.12),transparent_65%)]"
      />

      <div className="relative max-w-6xl mx-auto px-4 sm:px-8">
        {/* Top Bar Contract: 3 zones separated by gap-8 */}
        <header className="flex items-center justify-between gap-8 py-5 border-b border-[#141413]/20 dark:border-white/15">
          <button
            type="button"
            onClick={() => {
              setActiveTab('SCAN');
              setActiveResult(null);
            }}
            className="font-editorial text-2xl font-bold tracking-tight whitespace-nowrap shrink-0 text-left"
          >
            QR <span className="italic font-semibold">Shield</span>
          </button>

          <nav
            aria-label="Primary navigation"
            className="hidden md:flex items-center gap-7 text-sm font-semibold text-[#141413]/75 dark:text-[#F4EFE6]/75"
          >
            <button
              type="button"
              onClick={() => setActiveTab('SCAN')}
              className={`whitespace-nowrap shrink-0 hover:text-[#141413] dark:hover:text-white transition-colors ${
                activeTab === 'SCAN'
                  ? 'text-[#141413] dark:text-white underline decoration-[#FF4081] decoration-2 underline-offset-4'
                  : ''
              }`}
            >
              Scanner
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('HISTORY')}
              className={`whitespace-nowrap shrink-0 hover:text-[#141413] dark:hover:text-white transition-colors ${
                activeTab === 'HISTORY'
                  ? 'text-[#141413] dark:text-white underline decoration-[#FF4081] decoration-2 underline-offset-4'
                  : ''
              }`}
            >
              History ({history.length})
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('SETTINGS')}
              className={`whitespace-nowrap shrink-0 hover:text-[#141413] dark:hover:text-white transition-colors ${
                activeTab === 'SETTINGS'
                  ? 'text-[#141413] dark:text-white underline decoration-[#FF4081] decoration-2 underline-offset-4'
                  : ''
              }`}
            >
              Settings
            </button>
          </nav>

          <div className="shrink-0">
            <button
              type="button"
              onClick={() => {
                setActiveTab('SCAN');
                setActiveResult(null);
              }}
              className="shield-pill-btn bg-[#FF4081] text-white px-5 py-2.5 rounded-full text-sm font-bold flex items-center gap-2 whitespace-nowrap shrink-0 min-h-[44px]"
            >
              <span>Scan QR</span>
              <ArrowRight className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        </header>

        {/* Main Content */}
        <main className="pt-8 space-y-8">
          {/* Editorial Hero Title (shown on Scanner home) */}
          {activeTab === 'SCAN' && !activeResult && (
            <section className="space-y-3 max-w-2xl">
              <p className="text-xs font-bold tracking-wide text-[#141413]/75 dark:text-[#F4EFE6]/75">
                Offline QR Phishing &amp; Scam Detector
              </p>
              <h1 className="font-editorial text-4xl sm:text-5xl font-bold leading-[1.08] text-[#141413] dark:text-[#F4EFE6] text-balance">
                Check every QR{' '}
                <span className="relative inline-block italic font-semibold">
                  before
                  <svg
                    aria-hidden="true"
                    viewBox="0 0 180 14"
                    fill="none"
                    className="w-full h-3 -mt-1 text-[#FF4081]"
                  >
                    <path
                      d="M2 9C26 3 44 13 68 7C92 1 112 12 136 6C154 2 168 9 178 6"
                      stroke="currentColor"
                      strokeWidth="3.2"
                      strokeLinecap="round"
                    />
                  </svg>
                </span>{' '}
                you act.
              </h1>
              <p className="text-base text-[#141413]/80 dark:text-[#F4EFE6]/80 leading-relaxed">
                Detect payment scams, rogue Wi-Fi networks, and phishing links right on your phone
                — or switch to Family Mode for plain-language guidance.
              </p>
            </section>
          )}

          {/* Optional Onboarding Banner */}
          {activeTab === 'SCAN' && !activeResult && !settings.onboardingCompleted && (
            <OnboardingBanner
              onDismiss={() => setSettings({ ...settings, onboardingCompleted: true })}
            />
          )}

          {/* Active Screen */}
          {activeTab === 'SCAN' &&
            (activeResult ? (
              <SafetyScorecard
                result={activeResult}
                familyMode={familyMode}
                checksExpanded={checksExpanded}
                onToggleChecksExpanded={() => setChecksExpanded((prev) => !prev)}
                onToggleFamilyMode={() => setFamilyMode((prev) => !prev)}
                onScanAnother={() => setActiveResult(null)}
                onReanalyzeWifiEnv={handleReanalyzeWifi}
              />
            ) : (
              <ScannerPanel onQrDecoded={handleQrDecoded} />
            ))}

          {activeTab === 'HISTORY' && (
            <HistoryPanel
              items={history}
              onSelectResult={(res) => {
                setActiveResult(res);
                setFamilyMode(settings.familyModeDefault);
                setChecksExpanded(false);
                setActiveTab('SCAN');
              }}
              onDeleteItem={handleDeleteHistoryItem}
              onClearAll={handleClearHistory}
              onGoToScanner={() => {
                setActiveTab('SCAN');
                setActiveResult(null);
              }}
            />
          )}

          {activeTab === 'SETTINGS' && (
            <SettingsPanel
              settings={settings}
              onUpdateSettings={setSettings}
              onShowOnboarding={() => {
                setSettings({ ...settings, onboardingCompleted: false });
                setActiveTab('SCAN');
                setActiveResult(null);
              }}
            />
          )}
        </main>
      </div>

      {/* Mobile Bottom Tab Bar (Thumb-Zone Ergonomics, <= 15% height) */}
      <nav
        aria-label="Mobile bottom navigation"
        className="md:hidden fixed bottom-0 inset-x-0 z-40 bg-[#FDF9EE]/95 dark:bg-[#141318]/95 backdrop-blur-md border-t-[1.5px] border-[#141413] dark:border-white/20 grid grid-cols-3 h-16"
      >
        <button
          type="button"
          onClick={() => setActiveTab('SCAN')}
          className={`flex flex-col items-center justify-center gap-0.5 text-[11px] font-semibold ${
            activeTab === 'SCAN'
              ? 'text-[#FF4081]'
              : 'text-[#141413]/70 dark:text-[#F4EFE6]/70'
          }`}
        >
          <QrCode className="w-5 h-5" aria-hidden="true" />
          <span>Scanner</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('HISTORY')}
          className={`flex flex-col items-center justify-center gap-0.5 text-[11px] font-semibold ${
            activeTab === 'HISTORY'
              ? 'text-[#FF4081]'
              : 'text-[#141413]/70 dark:text-[#F4EFE6]/70'
          }`}
        >
          <History className="w-5 h-5" aria-hidden="true" />
          <span>History</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('SETTINGS')}
          className={`flex flex-col items-center justify-center gap-0.5 text-[11px] font-semibold ${
            activeTab === 'SETTINGS'
              ? 'text-[#FF4081]'
              : 'text-[#141413]/70 dark:text-[#F4EFE6]/70'
          }`}
        >
          <SettingsIcon className="w-5 h-5" aria-hidden="true" />
          <span>Settings</span>
        </button>
      </nav>
    </div>
  );
}
