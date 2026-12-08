import React, { useMemo, useState } from 'react';
import {
  CreditCard,
  Link2,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  TriangleAlert,
  Wifi,
} from 'lucide-react';
import { AnalysisResult, QrCategory, RiskLevel } from '../domain/models';

interface HistoryPanelProps {
  items: AnalysisResult[];
  onSelectResult: (result: AnalysisResult) => void;
  onDeleteItem: (id: string) => void;
  onClearAll: () => void;
  onGoToScanner: () => void;
}

export const HistoryPanel: React.FC<HistoryPanelProps> = ({
  items,
  onSelectResult,
  onDeleteItem,
  onClearAll,
  onGoToScanner,
}) => {
  const [query, setQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | QrCategory>('ALL');
  const [riskFilter, setRiskFilter] = useState<'ALL' | RiskLevel>('ALL');
  const [confirmClear, setConfirmClear] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (categoryFilter !== 'ALL' && item.category !== categoryFilter) return false;
      if (riskFilter !== 'ALL' && item.riskLevel !== riskFilter) return false;
      if (!q) return true;
      return (
        item.summary.toLowerCase().includes(q) ||
        item.rawContent.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q)
      );
    });
  }, [items, query, categoryFilter, riskFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="font-editorial text-3xl font-semibold text-[#141413] dark:text-[#F4EFE6]">
            Scan history
          </h2>
          <p className="text-sm text-[#141413]/75 dark:text-[#F4EFE6]/75 mt-1">
            Stored strictly on this device. Tap any entry to review its full Safety Scorecard.
          </p>
        </div>

        {items.length > 0 && (
          <div className="flex items-center gap-2">
            {confirmClear ? (
              <>
                <button
                  type="button"
                  onClick={() => {
                    onClearAll();
                    setConfirmClear(false);
                  }}
                  className="shield-pill-btn bg-[#BE123C] text-white px-4 py-2 rounded-full text-xs font-bold min-h-[44px]"
                >
                  Confirm clear all
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmClear(false)}
                  className="shield-pill-btn bg-white dark:bg-[#24212C] text-[#141413] dark:text-[#F4EFE6] px-4 py-2 rounded-full text-xs font-semibold min-h-[44px]"
                >
                  Cancel
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmClear(true)}
                className="shield-pill-btn bg-[#FCE1EE] dark:bg-[#3E1D2B] text-[#141413] dark:text-[#F4EFE6] px-4 py-2 rounded-full text-xs font-semibold flex items-center gap-1.5 min-h-[44px]"
              >
                <Trash2 className="w-4 h-4" aria-hidden="true" />
                <span>Clear all</span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* Search & Filter Controls */}
      <div className="shield-card rounded-2xl bg-[#FFF9D6] dark:bg-[#232018] p-4 space-y-3">
        <div className="relative">
          <Search
            className="w-4 h-4 text-[#141413]/55 dark:text-[#F4EFE6]/55 absolute left-3.5 top-1/2 -translate-y-1/2"
            aria-hidden="true"
          />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by merchant, Wi-Fi name, URL, or payload..."
            aria-label="Search scan history"
            className="w-full pl-10 pr-4 py-2.5 rounded-xl border-[1.5px] border-[#141413]/25 dark:border-white/20 bg-white dark:bg-[#18161D] text-sm text-[#141413] dark:text-[#F4EFE6] focus:outline-none focus:ring-2 focus:ring-[#FF4081] min-h-[44px]"
          />
        </div>

        <div className="flex flex-wrap items-center gap-4">
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by category">
            {(['ALL', 'PAYMENT', 'WIFI', 'OTHER'] as const).map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategoryFilter(cat)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors min-h-[36px] whitespace-nowrap shrink-0 ${
                  categoryFilter === cat
                    ? 'bg-[#141413] text-white dark:bg-[#F4EFE6] dark:text-[#141413]'
                    : 'bg-white/75 dark:bg-[#18161D] text-[#141413] dark:text-[#F4EFE6] border border-[#141413]/20 dark:border-white/15'
                }`}
              >
                {cat === 'ALL' ? 'All types' : cat}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by risk level">
            {(['ALL', 'SAFE', 'SUSPICIOUS', 'DANGEROUS'] as const).map((risk) => (
              <button
                key={risk}
                type="button"
                onClick={() => setRiskFilter(risk)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors min-h-[36px] whitespace-nowrap shrink-0 ${
                  riskFilter === risk
                    ? 'bg-[#FF4081] text-white'
                    : 'bg-white/75 dark:bg-[#18161D] text-[#141413] dark:text-[#F4EFE6] border border-[#141413]/20 dark:border-white/15'
                }`}
              >
                {risk === 'ALL' ? 'All risk levels' : risk}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Empty or Filtered List */}
      {items.length === 0 ? (
        <div className="shield-card rounded-2xl bg-[#EAD9FA] dark:bg-[#272036] p-8 text-center space-y-4">
          <h3 className="font-editorial text-2xl font-semibold text-[#141413] dark:text-[#F4EFE6]">
            No scans recorded yet
          </h3>
          <p className="text-sm text-[#141413]/75 dark:text-[#F4EFE6]/75 max-w-md mx-auto">
            Every QR code you scan or upload is analyzed locally and saved here for quick reference.
          </p>
          <button
            type="button"
            onClick={onGoToScanner}
            className="shield-pill-btn bg-[#FF4081] text-white px-6 py-2.5 rounded-full text-sm font-semibold min-h-[44px]"
          >
            Scan your first QR
          </button>
        </div>
      ) : filtered.length === 0 ? (
        <div className="shield-card rounded-2xl bg-[#FFF9D6] dark:bg-[#232018] p-6 text-center">
          <p className="text-sm font-medium text-[#141413] dark:text-[#F4EFE6]">
            No scans match your current search or filter.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((item) => {
            const CatIcon =
              item.category === 'PAYMENT' ? CreditCard : item.category === 'WIFI' ? Wifi : Link2;
            const RiskIcon =
              item.riskLevel === 'SAFE'
                ? ShieldCheck
                : item.riskLevel === 'SUSPICIOUS'
                  ? TriangleAlert
                  : ShieldAlert;
            const cardTint =
              item.riskLevel === 'SAFE'
                ? 'bg-[#D9F7E8] dark:bg-[#1A3327]'
                : item.riskLevel === 'SUSPICIOUS'
                  ? 'bg-[#FDF09E] dark:bg-[#3A3118]'
                  : 'bg-[#FCE1EE] dark:bg-[#3E1D2B]';

            return (
              <div
                key={item.id}
                className={`shield-card ${cardTint} rounded-2xl p-4 flex items-center justify-between gap-4`}
              >
                <button
                  type="button"
                  onClick={() => onSelectResult(item)}
                  className="flex items-center gap-4 min-w-0 flex-1 text-left min-h-[48px]"
                >
                  <div className="shield-icon-tile w-11 h-11 rounded-xl flex items-center justify-center shrink-0">
                    <CatIcon className="w-5 h-5 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-[#141413]/75 dark:text-[#F4EFE6]/75">
                      <span className="inline-flex items-center gap-1">
                        <RiskIcon className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{item.riskLevel}</span>
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">{item.threatScore}%</span>
                      <span aria-hidden="true">·</span>
                      <span>{item.category}</span>
                      <span aria-hidden="true">·</span>
                      <span>{new Date(item.timestamp).toLocaleDateString()}</span>
                    </div>
                    <div className="font-semibold text-base text-[#141413] dark:text-[#F4EFE6] truncate mt-0.5">
                      {item.summary}
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => onDeleteItem(item.id)}
                  aria-label={`Delete scan ${item.summary}`}
                  className="p-2.5 rounded-xl hover:bg-black/10 dark:hover:bg-white/10 min-h-[44px] min-w-[44px] flex items-center justify-center shrink-0"
                >
                  <Trash2 className="w-4 h-4 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
                </button>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
