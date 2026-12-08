import React, { useState } from 'react';
import {
  Ban,
  CheckCircle2,
  ExternalLink,
  ShieldAlert,
  TriangleAlert,
  Volume2,
  VolumeX,
} from 'lucide-react';
import { AnalysisResult } from '../domain/models';
import { mapToFamilyVerdict } from '../domain/useCases';

interface FamilyModeCardProps {
  result: AnalysisResult;
  onProceedAction: () => void;
  onExitFamilyMode: () => void;
}

const TONE_STYLES = {
  GREEN: {
    card: 'bg-[#D9F7E8] dark:bg-[#1A3327]',
    badge: 'bg-[#15803D] text-white',
    label: 'GREEN · LOW RISK',
    Icon: CheckCircle2,
  },
  YELLOW: {
    card: 'bg-[#FDF09E] dark:bg-[#3A3118]',
    badge: 'bg-[#B45309] text-white',
    label: 'YELLOW · BE CAREFUL',
    Icon: TriangleAlert,
  },
  RED: {
    card: 'bg-[#FCE1EE] dark:bg-[#3E1D2B]',
    badge: 'bg-[#BE123C] text-white',
    label: 'RED · DO NOT OPEN',
    Icon: ShieldAlert,
  },
} as const;

export const FamilyModeCard: React.FC<FamilyModeCardProps> = ({
  result,
  onProceedAction,
  onExitFamilyMode,
}) => {
  const [speaking, setSpeaking] = useState(false);
  const verdict = mapToFamilyVerdict(result);
  const style = TONE_STYLES[verdict.tone];
  const Icon = style.Icon;
  const speechSupported = typeof window !== 'undefined' && 'speechSynthesis' in window;

  function handleSpeak() {
    if (!speechSupported) return;
    window.speechSynthesis.cancel();
    if (speaking) {
      setSpeaking(false);
      return;
    }
    const utterance = new SpeechSynthesisUtterance(verdict.spokenText);
    utterance.rate = 0.92;
    utterance.onend = () => setSpeaking(false);
    utterance.onerror = () => setSpeaking(false);
    setSpeaking(true);
    window.speechSynthesis.speak(utterance);
  }

  return (
    <div className="max-w-2xl mx-auto space-y-5">
      <div className="flex items-center justify-between">
        <span className="text-sm font-semibold text-[#141413]/75 dark:text-[#F4EFE6]/75">
          Family Mode · Simple, clear verdict
        </span>
        <button
          type="button"
          onClick={onExitFamilyMode}
          className="shield-pill-btn bg-white dark:bg-[#24212C] text-[#141413] dark:text-[#F4EFE6] px-4 py-2 rounded-full text-sm font-semibold min-h-[44px]"
        >
          Show full details
        </button>
      </div>

      <div
        className={`shield-card ${style.card} rounded-3xl p-8 sm:p-10 text-center space-y-6`}
        role="region"
        aria-label="Family Mode Verdict"
      >
        <div
          className={`inline-flex items-center gap-3 px-6 py-3 rounded-full border-[1.5px] border-[#141413] text-base font-bold tracking-wide ${style.badge}`}
        >
          <Icon className="w-7 h-7" aria-hidden="true" />
          <span>{style.label}</span>
        </div>

        <h2 className="font-editorial text-4xl sm:text-5xl font-bold text-[#141413] dark:text-[#F4EFE6]">
          {verdict.headline}
        </h2>

        <p className="text-xl sm:text-2xl font-medium text-[#141413] dark:text-[#F4EFE6] leading-relaxed max-w-lg mx-auto">
          {verdict.sentence}
        </p>

        <div className="flex flex-col sm:flex-row items-center justify-center gap-4 pt-2">
          {speechSupported && (
            <button
              type="button"
              onClick={handleSpeak}
              className="shield-pill-btn bg-white dark:bg-[#24212C] text-[#141413] dark:text-[#F4EFE6] px-6 py-3.5 rounded-full text-base font-semibold flex items-center justify-center gap-2.5 min-h-[52px] w-full sm:w-auto"
            >
              {speaking ? (
                <VolumeX className="w-5 h-5" aria-hidden="true" />
              ) : (
                <Volume2 className="w-5 h-5" aria-hidden="true" />
              )}
              <span>{speaking ? 'Stop reading' : 'Read aloud'}</span>
            </button>
          )}

          <button
            type="button"
            disabled={!result.actionAvailability.isAllowed}
            onClick={onProceedAction}
            className={`shield-pill-btn px-7 py-3.5 rounded-full text-base font-bold flex items-center justify-center gap-2.5 min-h-[52px] w-full sm:w-auto ${
              result.actionAvailability.isAllowed
                ? 'bg-[#141413] text-white dark:bg-[#F4EFE6] dark:text-[#141413]'
                : 'bg-[#E5E0D5] text-[#141413]/60'
            }`}
          >
            {result.actionAvailability.isAllowed ? (
              <ExternalLink className="w-5 h-5" aria-hidden="true" />
            ) : (
              <Ban className="w-5 h-5" aria-hidden="true" />
            )}
            <span>
              {result.actionAvailability.isAllowed
                ? result.actionAvailability.actionLabel
                : 'Blocked for safety'}
            </span>
          </button>
        </div>

        {!result.actionAvailability.isAllowed && (
          <p className="text-base font-medium text-[#881337] dark:text-[#FECDD3] pt-1">
            This button is turned off because this code is unsafe.
          </p>
        )}
      </div>
    </div>
  );
};
