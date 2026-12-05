import { sanitizeCsvCell, stripUntrustedDelimiters } from '../security/sanitize';
import type { DualHelixFormat } from '../types/api';
import type { ArtifactRecord, GraveyardEntry, LeaderboardLedger } from '../types/schemas';

export interface DualHelixSynthesisInput {
  artifacts: ArtifactRecord[];
  graveyard: GraveyardEntry[];
  leaderboard?: LeaderboardLedger | null;
}

const MAX_SANITIZE_DEPTH = 32;

export function sanitizeJsonUntrusted(val: unknown, depth = 0): unknown {
  if (val === null) return null;
  if (val === undefined) return undefined;
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') return Number.isFinite(val) ? val : null;
  if (typeof val === 'string') return stripUntrustedDelimiters(val);
  if (depth >= MAX_SANITIZE_DEPTH) return '[MAX_DEPTH]';
  if (Array.isArray(val)) {
    return val.map((item) => {
      const sanitized = sanitizeJsonUntrusted(item, depth + 1);
      return sanitized === undefined ? null : sanitized;
    });
  }
  if (typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (v === undefined) continue;
      const safeKey = stripUntrustedDelimiters(k);
      out[safeKey] = sanitizeJsonUntrusted(v, depth + 1);
    }
    return out;
  }
  return stripUntrustedDelimiters(String(val));
}

export function synthesizeDualHelixJson(input: DualHelixSynthesisInput): string {
  const payload = {
    schema_version: 'openrsi.dual_helix.v1',
    exported_at: new Date().toISOString(),
    counts: {
      positive_helix: input.artifacts.length,
      negative_helix: input.graveyard.length,
    },
    positive_helix: input.artifacts.map((a) =>
      sanitizeJsonUntrusted({
        ...a,
        parent_addr: a.parent_addr ?? a.parent_artifact_addr ?? null,
      })
    ),
    negative_helix: input.graveyard.map((g) => sanitizeJsonUntrusted(g)),
    pareto_frontiers: sanitizeJsonUntrusted(input.leaderboard?.pareto_frontiers ?? {}),
  };
  return JSON.stringify(payload, null, 2);
}

function sanitizeMdCell(value: unknown): string {
  const raw = value === null || value === undefined ? '' : String(value);
  return stripUntrustedDelimiters(raw).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function synthesizeDualHelixMarkdown(input: DualHelixSynthesisInput): string {
  const lines: string[] = [
    '# OpenRSI Dual-Helix RSI Trajectory',
    '',
    `Exported at: ${new Date().toISOString()}`,
    '',
    '## Positive Helix — Verified Artifacts',
    '',
  ];

  if (input.artifacts.length === 0) {
    lines.push('_No verified artifacts recorded yet._', '');
  } else {
    lines.push('| Artifact Address | Task | Parent | Primary Score | Contributor | Created At |');
    lines.push('|---|---|---|---|---|---|');
    for (const a of input.artifacts) {
      const parent = a.parent_addr ?? a.parent_artifact_addr ?? 'root';
      lines.push(
        `| ${sanitizeMdCell(a.artifact_addr)} | ${sanitizeMdCell(a.task_id)} | ${sanitizeMdCell(parent)} | ${sanitizeMdCell(a.primary_score)} | ${sanitizeMdCell(a.contributor_login)} (#${a.contributor_id}) | ${sanitizeMdCell(a.created_at)} |`
      );
    }
    lines.push('');
  }

  lines.push('## Negative Helix — Sanitized Failure Graveyard', '');
  if (input.graveyard.length === 0) {
    lines.push('_No graveyard entries recorded yet._', '');
  } else {
    lines.push('| Graveyard ID | Task | Failure Code | Summary (Sanitized) | Created At |');
    lines.push('|---|---|---|---|---|');
    for (const g of input.graveyard) {
      lines.push(
        `| ${sanitizeMdCell(g.graveyard_id)} | ${sanitizeMdCell(g.task_id)} | ${sanitizeMdCell(g.failure_code)} | ${sanitizeMdCell(g.summary_sanitized)} | ${sanitizeMdCell(g.created_at)} |`
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function synthesizeDualHelixCsv(input: DualHelixSynthesisInput): string {
  const header = [
    'helix',
    'task_id',
    'record_id',
    'artifact_addr',
    'parent_addr',
    'contributor_id',
    'status_or_failure',
    'primary_score',
    'summary_or_sha256',
    'timestamp',
  ].join(',');

  const rows: string[] = [header];

  for (const a of input.artifacts) {
    rows.push(
      [
        'positive',
        a.task_id,
        a.submission_id,
        a.artifact_addr,
        a.parent_addr ?? a.parent_artifact_addr ?? '',
        a.contributor_id,
        a.falsified ? 'FALSIFIED' : 'VERIFIED',
        a.primary_score,
        a.code_sha256,
        a.created_at,
      ]
        .map(sanitizeCsvCell)
        .join(',')
    );
  }

  for (const g of input.graveyard) {
    rows.push(
      [
        'negative',
        g.task_id,
        g.graveyard_id,
        '',
        '',
        g.contributor_id,
        g.failure_code,
        0,
        g.summary_sanitized,
        g.created_at,
      ]
        .map(sanitizeCsvCell)
        .join(',')
    );
  }

  return rows.join('\r\n') + '\r\n';
}

export function synthesizeDualHelix(fmt: DualHelixFormat, input: DualHelixSynthesisInput): string {
  if (fmt === 'json') return synthesizeDualHelixJson(input);
  if (fmt === 'markdown') return synthesizeDualHelixMarkdown(input);
  return synthesizeDualHelixCsv(input);
}

export function triggerTextDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
