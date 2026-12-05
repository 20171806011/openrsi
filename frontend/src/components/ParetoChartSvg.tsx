import React from 'react';
import { useI18n } from '../i18n/I18nContext';
import type { LeaderboardEntry } from '../types/schemas';

export type ParetoXMetric = 'runtime_ms' | 'bytes' | 'calls' | 'steps';

interface ParetoChartSvgProps {
  entries: LeaderboardEntry[];
  xMetric: ParetoXMetric;
  selectedAddr: string | null;
  onSelectEntry?: (entry: LeaderboardEntry) => void;
}

export function safeScale(val: number, minVal: number, maxVal: number, outMin: number, outMax: number): number {
  if (!Number.isFinite(val) || !Number.isFinite(minVal) || !Number.isFinite(maxVal)) {
    return (outMin + outMax) / 2;
  }
  const span = maxVal - minVal;
  if (!Number.isFinite(span) || span === 0) {
    return (outMin + outMax) / 2;
  }
  const ratio = (val - minVal) / span;
  const result = outMin + ratio * (outMax - outMin);
  return Number.isFinite(result) ? result : (outMin + outMax) / 2;
}

export function extractFootprintValue(entry: LeaderboardEntry, metric: ParetoXMetric): number {
  const raw = entry.resource_footprint[metric];
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return raw;
  }
  return entry.resource_footprint.runtime_ms ?? 0;
}

export const ParetoChartSvg: React.FC<ParetoChartSvgProps> = ({
  entries,
  xMetric,
  selectedAddr,
  onSelectEntry,
}) => {
  const { t } = useI18n();
  const width = 720;
  const height = 340;
  const padLeft = 64;
  const padRight = 28;
  const padTop = 28;
  const padBottom = 48;

  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const finiteEntries = entries.filter((e) => Number.isFinite(e.primary_score));
  const xs = finiteEntries.map((e) => extractFootprintValue(e, xMetric));
  const ys = finiteEntries.map((e) => e.primary_score);

  const minX = xs.length > 0 ? Math.min(...xs) : 0;
  const maxX = xs.length > 0 ? Math.max(...xs) : 1;
  const minY = ys.length > 0 ? Math.min(...ys) : 0;
  const maxY = ys.length > 0 ? Math.max(...ys) : 1;

  const points = finiteEntries.map((entry) => {
    const xv = extractFootprintValue(entry, xMetric);
    const yv = entry.primary_score;
    const cx = safeScale(xv, minX, maxX, padLeft + 16, padLeft + plotW - 16);
    const cy = safeScale(yv, minY, maxY, padTop + plotH - 16, padTop + 16);
    return { entry, cx, cy, xv, yv };
  });

  const paretoPts = points
    .filter((p) => p.entry.is_pareto)
    .sort((a, b) => a.cx - b.cx);
  const polylinePoints = paretoPts.map((p) => `${p.cx.toFixed(1)},${p.cy.toFixed(1)}`).join(' ');

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      width="100%"
      height={320}
      role="img"
      aria-label="OpenRSI Multi-Dimensional SOTA Pareto Frontier"
      style={{
        background: '#080d1a',
        border: '1px solid var(--border-subtle)',
        borderRadius: 'var(--radius-sm)',
      }}
    >
      {/* Gridlines */}
      {[0.25, 0.5, 0.75].map((frac) => {
        const gy = padTop + plotH * frac;
        return (
          <line
            key={frac}
            x1={padLeft}
            y1={gy}
            x2={padLeft + plotW}
            y2={gy}
            stroke="#1e293b"
            strokeDasharray="3 4"
          />
        );
      })}

      {/* Axes */}
      <line x1={padLeft} y1={padTop} x2={padLeft} y2={padTop + plotH} stroke="#475569" strokeWidth={1.5} />
      <line
        x1={padLeft}
        y1={padTop + plotH}
        x2={padLeft + plotW}
        y2={padTop + plotH}
        stroke="#475569"
        strokeWidth={1.5}
      />

      <text x={padLeft + plotW / 2} y={height - 12} textAnchor="middle" fill="#94a3b8" fontSize={12}>
        {xMetric}
      </text>
      <text
        x={18}
        y={padTop + plotH / 2}
        textAnchor="middle"
        fill="#94a3b8"
        fontSize={12}
        transform={`rotate(-90 18 ${padTop + plotH / 2})`}
      >
        primary_score
      </text>

      {points.length === 0 ? (
        <text x={width / 2} y={height / 2} textAnchor="middle" fill="#94a3b8" fontSize={14}>
          {t.leaderboard.noEntries}
        </text>
      ) : (
        <>
          {paretoPts.length >= 2 && (
            <polyline
              points={polylinePoints}
              fill="none"
              stroke="#10b981"
              strokeWidth={2}
              strokeDasharray="6 4"
            />
          )}

          {points.map(({ entry, cx, cy }) => {
            const isSelected = selectedAddr === entry.artifact_addr;
            const fill = entry.is_sota ? '#10b981' : entry.is_pareto ? '#38bdf8' : '#94a3b8';
            return (
              <g
                key={entry.artifact_addr}
                role="button"
                tabIndex={0}
                aria-label={`${entry.artifact_addr} score ${entry.primary_score}`}
                onClick={() => onSelectEntry?.(entry)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectEntry?.(entry);
                  }
                }}
                style={{ cursor: 'pointer' }}
              >
                {entry.is_sota && (
                  <circle cx={cx} cy={cy} r={12} fill="none" stroke="#10b981" strokeWidth={1.5} opacity={0.5} />
                )}
                <circle
                  cx={cx}
                  cy={cy}
                  r={isSelected ? 8 : 6}
                  fill={fill}
                  stroke={isSelected ? '#f8fafc' : '#0f172a'}
                  strokeWidth={2}
                />
                <text x={cx + 10} y={cy + 4} fill="#e2e8f0" fontSize={10.5} fontFamily="monospace">
                  {entry.artifact_addr}
                </text>
              </g>
            );
          })}
        </>
      )}
    </svg>
  );
};
