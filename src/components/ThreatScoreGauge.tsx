import React, { useEffect, useState } from 'react';
import { ShieldAlert, ShieldCheck, TriangleAlert } from 'lucide-react';
import { ShieldWording } from '../domain/constants';
import { RiskLevel } from '../domain/models';

interface ThreatScoreGaugeProps {
  score: number;
  riskLevel: RiskLevel;
}

const RISK_META: Record<
  RiskLevel,
  {
    label: string;
    stroke: string;
    cardBg: string;
    textColor: string;
    Icon: React.ComponentType<{ className?: string }>;
  }
> = {
  LOW_RISK: {
    label: ShieldWording.LOW_RISK_LABEL,
    stroke: '#15803D',
    cardBg: 'bg-[#D9F7E8] dark:bg-[#1A3327]',
    textColor: 'text-[#14532D] dark:text-[#A7F3D0]',
    Icon: ShieldCheck,
  },
  SUSPICIOUS: {
    label: ShieldWording.SUSPICIOUS_LABEL,
    stroke: '#B45309',
    cardBg: 'bg-[#FDF09E] dark:bg-[#3A3118]',
    textColor: 'text-[#78350F] dark:text-[#FDE68A]',
    Icon: TriangleAlert,
  },
  DANGEROUS: {
    label: ShieldWording.DANGEROUS_LABEL,
    stroke: '#BE123C',
    cardBg: 'bg-[#FCE1EE] dark:bg-[#3E1D2B]',
    textColor: 'text-[#881337] dark:text-[#FECDD3]',
    Icon: ShieldAlert,
  },
};

export const ThreatScoreGauge: React.FC<ThreatScoreGaugeProps> = ({ score, riskLevel }) => {
  const [animatedScore, setAnimatedScore] = useState(0);
  const meta = RISK_META[riskLevel];
  const Icon = meta.Icon;

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      setAnimatedScore(score);
    });
    return () => cancelAnimationFrame(id);
  }, [score]);

  const radius = 54;
  const circumference = Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, animatedScore));
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  return (
    <div
      className={`shield-card ${meta.cardBg} rounded-2xl p-5 flex flex-col items-center justify-center text-center`}
      aria-label={`Threat score ${score} percent, risk level ${meta.label}`}
    >
      <div className="relative w-40 h-24 flex items-end justify-center">
        <svg viewBox="0 0 140 80" className="w-full h-full overflow-visible" aria-hidden="true">
          <path
            d="M 16 70 A 54 54 0 0 1 124 70"
            fill="none"
            stroke="currentColor"
            strokeWidth="12"
            strokeLinecap="round"
            className="text-[#141413]/15 dark:text-white/15"
          />
          <path
            d="M 16 70 A 54 54 0 0 1 124 70"
            fill="none"
            stroke={meta.stroke}
            strokeWidth="12"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            style={{
              transition: 'stroke-dashoffset 600ms cubic-bezier(0.16, 1, 0.3, 1)',
            }}
          />
        </svg>
        <div className="absolute bottom-0 flex flex-col items-center">
          <span className="font-editorial text-4xl font-bold tabular-nums leading-none text-[#141413] dark:text-[#F4EFE6]">
            {score}%
          </span>
        </div>
      </div>

      <div className={`mt-3 flex items-center gap-2 font-bold text-sm tracking-wide ${meta.textColor}`}>
        <Icon className="w-5 h-5" aria-hidden="true" />
        <span>{meta.label}</span>
      </div>
      <p className="text-xs text-[#141413]/70 dark:text-[#F4EFE6]/70 mt-1">
        Threat Score · Low risk 5–24% · Caution 25–49% · Blocked 50%+
      </p>
    </div>
  );
};
