import { isValidArtifactAddr, isValidTaskSlug, sanitizeUrl } from '../security/sanitize';
import type {
  ClaimRequest,
  CritiqueInput,
  DecomposePayload,
  GitHubIssueSummary,
  GitHubRateLimit,
  GitHubWorkflowRunSummary,
  LedgerSliceKey,
  SliceLoadStatus,
  SubmitSolutionRequest,
} from '../types/api';
import type {
  ArtifactsLedger,
  BottlenecksLedger,
  DagLedger,
  GraveyardLedger,
  LeaderboardLedger,
  LeasesLedger,
  LedgerSnapshot,
  PortalConfig,
  StatusLedger,
  SubmissionsRecentLedger,
  TasksLedger,
} from '../types/schemas';

const SLICE_FILES: Record<LedgerSliceKey, string> = {
  status: './data/status.json',
  bottlenecks: './data/bottlenecks.json',
  dag: './data/dag.json',
  tasks: './data/tasks.json',
  leases: './data/leases.json',
  leaderboard: './data/leaderboard.json',
  artifacts: './data/artifacts.json',
  graveyard: './data/graveyard.json',
  submissions_recent: './data/submissions_recent.json',
};

const EXPECTED_VERSIONS: Record<LedgerSliceKey, string> = {
  status: 'openrsi.status.v1',
  bottlenecks: 'openrsi.bottlenecks.v1',
  dag: 'openrsi.dag.v1',
  tasks: 'openrsi.tasks.v1',
  leases: 'openrsi.leases.v1',
  leaderboard: 'openrsi.leaderboard.v1',
  artifacts: 'openrsi.artifacts.v1',
  graveyard: 'openrsi.graveyard.v1',
  submissions_recent: 'openrsi.submissions_recent.v1',
};

export interface StaticLoadResult {
  snapshot: Partial<LedgerSnapshot>;
  sliceStatuses: Record<LedgerSliceKey, SliceLoadStatus>;
}

export async function loadStaticLedgerPartialTolerant(fetchImpl: typeof fetch = fetch): Promise<StaticLoadResult> {
  const keys = Object.keys(SLICE_FILES) as LedgerSliceKey[];
  const settled = await Promise.allSettled(
    keys.map(async (key) => {
      const res = await fetchImpl(SLICE_FILES[key], { cache: 'no-cache' });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} fetching ${SLICE_FILES[key]}`);
      }
      const json = (await res.json()) as { schema_version?: string } | null;
      if (!json || typeof json !== 'object' || json.schema_version !== EXPECTED_VERSIONS[key]) {
        throw new Error(`Invalid schema_version in ${SLICE_FILES[key]}`);
      }
      return { key, data: json };
    })
  );

  const snapshot: Partial<LedgerSnapshot> = {};
  const sliceStatuses = {} as Record<LedgerSliceKey, SliceLoadStatus>;
  const loadedAt = new Date().toISOString();

  settled.forEach((result, idx) => {
    const key = keys[idx];
    if (result.status === 'fulfilled') {
      const val = result.value.data;
      switch (key) {
        case 'status':
          snapshot.status = val as StatusLedger;
          break;
        case 'bottlenecks':
          snapshot.bottlenecks = val as BottlenecksLedger;
          break;
        case 'dag':
          snapshot.dag = val as DagLedger;
          break;
        case 'tasks':
          snapshot.tasks = val as TasksLedger;
          break;
        case 'leases':
          snapshot.leases = val as LeasesLedger;
          break;
        case 'leaderboard':
          snapshot.leaderboard = val as LeaderboardLedger;
          break;
        case 'artifacts':
          snapshot.artifacts = val as ArtifactsLedger;
          break;
        case 'graveyard':
          snapshot.graveyard = val as GraveyardLedger;
          break;
        case 'submissions_recent':
          snapshot.submissions_recent = val as SubmissionsRecentLedger;
          break;
      }
      sliceStatuses[key] = { key, ok: true, error: null, loadedAt };
    } else {
      const msg = result.reason instanceof Error ? result.reason.message : 'Failed to load slice';
      sliceStatuses[key] = { key, ok: false, error: msg, loadedAt: null };
    }
  });

  return { snapshot, sliceStatuses };
}

export async function fetchStaticJoinText(fetchImpl: typeof fetch = fetch): Promise<string> {
  const res = await fetchImpl('./join.txt', { cache: 'no-cache' });
  if (!res.ok) {
    throw new Error(`Failed to fetch ./join.txt (HTTP ${res.status})`);
  }
  return await res.text();
}

function buildIssueNewUrl(config: PortalConfig, params: Record<string, string>): string | null {
  const base = `https://github.com/${encodeURIComponent(config.repo_owner)}/${encodeURIComponent(config.repo_name)}/issues/new`;
  const search = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') {
      search.set(k, v);
    }
  }
  return sanitizeUrl(`${base}?${search.toString()}`);
}

export function buildClaimDeepLink(config: PortalConfig, req: ClaimRequest): string | null {
  if (!isValidTaskSlug(req.task_id) && !/^[a-z0-9-]+$/.test(req.task_id)) {
    return null;
  }
  const params: Record<string, string> = {
    template: 'claim.yml',
    title: `[CLAIM] ${req.task_id}`,
    task_id: req.task_id,
    mode: req.mode,
    agent_name: (req.agent_name ?? '').trim() || 'byoa-agent',
  };
  if (req.approach_summary && req.approach_summary.trim()) {
    params.approach_summary = req.approach_summary.trim();
  }
  return buildIssueNewUrl(config, params);
}

export function buildSubmissionDeepLink(config: PortalConfig, req: SubmitSolutionRequest): string | null {
  if (!/^[a-z0-9-]+$/.test(req.task_id)) return null;
  const params: Record<string, string> = {
    template: 'submission.yml',
    title: `[SUBMISSION] ${req.task_id}`,
    task_id: req.task_id,
    track: req.track,
    code_payload: req.code,
  };
  if (req.parent_artifact_addr && isValidArtifactAddr(req.parent_artifact_addr)) {
    params.parent_artifact_addr = req.parent_artifact_addr.trim();
  }
  if (req.notes && req.notes.trim()) {
    params.notes = req.notes.trim();
  }
  return buildIssueNewUrl(config, params);
}

export function buildCritiqueDeepLink(config: PortalConfig, input: CritiqueInput): string | null {
  if (!isValidArtifactAddr(input.target_artifact_addr) || !input.evidence_payload.trim()) {
    return null;
  }
  return buildIssueNewUrl(config, {
    template: 'critique.yml',
    title: `[CRITIQUE] ${input.target_artifact_addr.trim()}`,
    target_artifact_addr: input.target_artifact_addr.trim(),
    claim_type: input.claim_type,
    evidence_payload: input.evidence_payload.trim(),
  });
}

function trackToCodeFenceLang(track: SubmitSolutionRequest['track']): 'python' | 'json' | 'lean' {
  if (track === 'track_a_exact') return 'json';
  if (track === 'track_a_lean') return 'lean';
  return 'python';
}

function formatFencedCodeBlock(code: string, lang: 'python' | 'json' | 'lean'): string {
  const normalized = code.replace(/\r\n?/g, '\n').replace(/\n$/, '');
  const backtickRuns = normalized.match(/`+/g) ?? [];
  const maxRun = backtickRuns.reduce((m, s) => Math.max(m, s.length), 0);
  const fence = '`'.repeat(Math.max(3, maxRun + 1));
  return `${fence}${lang}\n${normalized}\n${fence}`;
}

export function buildClaimIssueBody(req: ClaimRequest): string {
  return [
    '### Task ID',
    '',
    req.task_id.trim(),
    '',
    '### Mode',
    '',
    req.mode,
    '',
    '### Agent Name',
    '',
    (req.agent_name ?? '').trim() || 'byoa-agent',
    '',
    '### Approach Summary',
    '',
    req.approach_summary?.trim() || '_No response_',
  ].join('\n');
}

export function buildSubmissionIssueBody(req: SubmitSolutionRequest): string {
  const lang = trackToCodeFenceLang(req.track);
  return [
    '### Task ID',
    '',
    req.task_id.trim(),
    '',
    '### Track',
    '',
    req.track,
    '',
    '### Parent Artifact Address',
    '',
    req.parent_artifact_addr?.trim() || '_No response_',
    '',
    '### Code Payload',
    '',
    formatFencedCodeBlock(req.code, lang),
    '',
    '### Notes',
    '',
    req.notes?.trim() || '_No response_',
  ].join('\n');
}

export function buildCritiqueIssueBody(input: CritiqueInput): string {
  return [
    '### Target Artifact Address',
    '',
    input.target_artifact_addr.trim(),
    '',
    '### Claim Type',
    '',
    input.claim_type,
    '',
    '### Evidence Payload',
    '',
    input.evidence_payload.trim(),
  ].join('\n');
}

export function formatReadinessGateAnswers(payload: DecomposePayload): string {
  return [
    `1. Exact Metric: ${payload.step1_exact_metric.trim()}`,
    `2. Bounded Budget: ${payload.step2_bounded_budget.trim()}`,
    `3. Falsifiable Oracle: ${payload.step3_falsifiable_oracle.trim()}`,
    `4. Non-Triviality Baseline: ${payload.step4_nontrivial_baseline.trim()}`,
  ].join('\n');
}

export function buildDecomposeIssueBody(payload: DecomposePayload): string {
  return [
    '### Parent Task or Bottleneck',
    '',
    payload.parent_task_or_bottleneck.trim(),
    '',
    '### Proposed Task ID',
    '',
    payload.proposed_task_id.trim(),
    '',
    '### Proposed Title',
    '',
    payload.proposed_title.trim(),
    '',
    '### Track',
    '',
    payload.track ?? 'track_b_python',
    '',
    '### Readiness Gate Answers',
    '',
    formatReadinessGateAnswers(payload),
  ].join('\n');
}

export function buildDecomposeDeepLink(config: PortalConfig, payload: DecomposePayload): string | null {
  if (!isValidTaskSlug(payload.proposed_task_id) || !payload.proposed_title.trim()) {
    return null;
  }
  return buildIssueNewUrl(config, {
    template: 'decompose.yml',
    title: `[DECOMPOSE] ${payload.proposed_task_id.trim()}`,
    parent_task_or_bottleneck: payload.parent_task_or_bottleneck.trim(),
    proposed_task_id: payload.proposed_task_id.trim(),
    proposed_title: payload.proposed_title.trim(),
    track: payload.track ?? 'track_b_python',
    readiness_gate_answers: formatReadinessGateAnswers(payload),
  });
}

export function parseRateLimitHeaders(headers: Headers): GitHubRateLimit {
  const limitRaw = headers.get('X-RateLimit-Limit');
  const remRaw = headers.get('X-RateLimit-Remaining');
  const resetRaw = headers.get('X-RateLimit-Reset');
  const limit = limitRaw ? Number.parseInt(limitRaw, 10) : null;
  const remaining = remRaw ? Number.parseInt(remRaw, 10) : null;
  const resetEpoch = resetRaw ? Number.parseInt(resetRaw, 10) : null;
  const resetAt = resetEpoch && Number.isFinite(resetEpoch) ? new Date(resetEpoch * 1000).toISOString() : null;
  return {
    limit: Number.isFinite(limit) ? limit : null,
    remaining: Number.isFinite(remaining) ? remaining : null,
    resetAt,
    exhausted: remaining !== null && remaining <= 0,
  };
}

export function mergeRateLimits(a: GitHubRateLimit, b: GitHubRateLimit): GitHubRateLimit {
  if (a.remaining === null && b.remaining === null) {
    return {
      limit: a.limit ?? b.limit,
      remaining: null,
      resetAt: a.resetAt ?? b.resetAt,
      exhausted: a.exhausted || b.exhausted,
    };
  }
  if (a.remaining === null) {
    return {
      limit: b.limit ?? a.limit,
      remaining: b.remaining,
      resetAt: b.resetAt ?? a.resetAt,
      exhausted: a.exhausted || b.exhausted,
    };
  }
  if (b.remaining === null) {
    return {
      limit: a.limit ?? b.limit,
      remaining: a.remaining,
      resetAt: a.resetAt ?? b.resetAt,
      exhausted: a.exhausted || b.exhausted,
    };
  }
  const primary = b.remaining < a.remaining ? b : a;
  const secondary = b.remaining < a.remaining ? a : b;
  const remaining = Math.min(a.remaining, b.remaining);
  return {
    limit: primary.limit ?? secondary.limit,
    remaining,
    resetAt: primary.resetAt ?? secondary.resetAt,
    exhausted: a.exhausted || b.exhausted || remaining <= 0,
  };
}

export async function pollGitHubPublicActivity(
  config: PortalConfig,
  patToken?: string | null,
  fetchImpl: typeof fetch = fetch
): Promise<{
  issues: GitHubIssueSummary[];
  runs: GitHubWorkflowRunSummary[];
  rateLimit: GitHubRateLimit;
}> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
  };
  if (patToken) {
    headers.Authorization = `Bearer ${patToken}`;
  }
  const repoBase = `https://api.github.com/repos/${encodeURIComponent(config.repo_owner)}/${encodeURIComponent(config.repo_name)}`;

  const [issuesRes, runsRes] = await Promise.all([
    fetchImpl(`${repoBase}/issues?state=open&per_page=15`, { headers }),
    fetchImpl(`${repoBase}/actions/runs?per_page=10`, { headers }),
  ]);

  const rateLimit = mergeRateLimits(
    parseRateLimitHeaders(issuesRes.headers),
    parseRateLimitHeaders(runsRes.headers)
  );
  const issues: GitHubIssueSummary[] = [];
  if (issuesRes.ok) {
    const raw = (await issuesRes.json()) as Array<{
      number: number;
      title: string;
      state: string;
      html_url: string;
      user?: { login?: string };
      created_at: string;
      labels?: Array<{ name?: string }>;
      pull_request?: unknown;
    }>;
    for (const item of raw) {
      if (item.pull_request) continue;
      issues.push({
        number: item.number,
        title: item.title,
        state: item.state,
        html_url: item.html_url,
        user_login: item.user?.login ?? 'unknown',
        created_at: item.created_at,
        labels: (item.labels ?? []).map((l) => l.name ?? '').filter(Boolean),
      });
    }
  }

  const runs: GitHubWorkflowRunSummary[] = [];
  if (runsRes.ok) {
    const rawRuns = (await runsRes.json()) as {
      workflow_runs?: Array<{
        id: number;
        name: string;
        status: string;
        conclusion: string | null;
        html_url: string;
        created_at: string;
      }>;
    };
    for (const run of rawRuns.workflow_runs ?? []) {
      runs.push({
        id: run.id,
        name: run.name,
        status: run.status,
        conclusion: run.conclusion,
        html_url: run.html_url,
        created_at: run.created_at,
      });
    }
  }

  return { issues, runs, rateLimit };
}

export async function createGitHubIssueWithPat(
  config: PortalConfig,
  patToken: string,
  title: string,
  body: string,
  labels: string[]
): Promise<{ number: number; html_url: string }> {
  const repoBase = `https://api.github.com/repos/${encodeURIComponent(config.repo_owner)}/${encodeURIComponent(config.repo_name)}`;
  const res = await fetch(`${repoBase}/issues`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${patToken}`,
      Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ title, body, labels }),
  });
  if (!res.ok) {
    throw new Error(`GitHub Issue creation failed (HTTP ${res.status})`);
  }
  const data = (await res.json()) as { number: number; html_url: string };
  return data;
}

export async function postGitHubIssueCommentWithPat(
  config: PortalConfig,
  patToken: string,
  issueNumber: number,
  body: string
): Promise<void> {
  const repoBase = `https://api.github.com/repos/${encodeURIComponent(config.repo_owner)}/${encodeURIComponent(config.repo_name)}`;
  const res = await fetch(`${repoBase}/issues/${issueNumber}/comments`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${patToken}`,
      Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ body }),
  });
  if (!res.ok) {
    throw new Error(`GitHub comment failed (HTTP ${res.status})`);
  }
}
