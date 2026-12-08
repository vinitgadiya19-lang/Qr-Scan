import React from 'react';
import { Check, Lock, QrCode, Users } from 'lucide-react';

interface OnboardingBannerProps {
  onDismiss: () => void;
}

export const OnboardingBanner: React.FC<OnboardingBannerProps> = ({ onDismiss }) => {
  const steps = [
    {
      title: '1. Scan or upload',
      desc: 'Point your camera or pick any QR screenshot from your gallery.',
      bg: 'bg-[#EAD9FA] dark:bg-[#272036]',
      Icon: QrCode,
    },
    {
      title: '2. Inspect before acting',
      desc: 'Threat scores of 50% or higher automatically lock unsafe links and scams.',
      bg: 'bg-[#FDF09E] dark:bg-[#3A3118]',
      Icon: Lock,
    },
    {
      title: '3. Family Mode',
      desc: 'Switch to one plain-language Green, Yellow, or Red verdict with voice readout.',
      bg: 'bg-[#D9F7E8] dark:bg-[#1A3327]',
      Icon: Users,
    },
  ];

  return (
    <section
      aria-label="How QR Shield protects you"
      className="shield-card rounded-2xl bg-[#FFF9D6] dark:bg-[#232018] p-5 sm:p-6 space-y-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-editorial text-xl sm:text-2xl font-semibold text-[#141413] dark:text-[#F4EFE6]">
            How QR Shield keeps you safe
          </h2>
          <p className="text-xs sm:text-sm text-[#141413]/75 dark:text-[#F4EFE6]/75">
            Everything runs locally on your device — zero uploads, zero tracking.
          </p>
        </div>
        <button
          type="button"
          onClick={onDismiss}
          className="shield-pill-btn bg-[#141413] dark:bg-[#F4EFE6] text-white dark:text-[#141413] px-4 py-2 rounded-full text-xs font-semibold flex items-center gap-1.5 min-h-[44px]"
        >
          <Check className="w-4 h-4" aria-hidden="true" />
          <span>Got it</span>
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
        {steps.map(({ title, desc, bg, Icon }) => (
          <div key={title} className={`shield-card ${bg} rounded-xl p-4 flex items-start gap-3`}>
            <div className="shield-icon-tile w-10 h-10 rounded-xl flex items-center justify-center shrink-0">
              <Icon className="w-5 h-5 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
            </div>
            <div>
              <div className="font-semibold text-sm text-[#141413] dark:text-[#F4EFE6]">
                {title}
              </div>
              <p className="text-xs text-[#141413]/80 dark:text-[#F4EFE6]/80 mt-0.5 leading-relaxed">
                {desc}
              </p>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
};
