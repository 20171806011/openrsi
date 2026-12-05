import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AntiSlopGateForm } from '../src/components/AntiSlopGateForm';
import { I18nProvider } from '../src/i18n/I18nContext';
import { CritiquesPage } from '../src/pages/CritiquesPage';
import { TaskDetailPage } from '../src/pages/TaskDetailPage';
import { PAT_SESSION_KEY } from '../src/security/patGuard';
import { validateAntiSlopDecompose } from '../src/services/antiSlopValidator';
import { DEFAULT_PORTAL_CONFIG } from '../src/services/bootstrap';
import { DataProviderProvider, useDataProvider } from '../src/services/dataProvider';
import {
  buildClaimIssueBody,
  buildCritiqueIssueBody,
  buildDecomposeDeepLink,
  buildDecomposeIssueBody,
  buildSubmissionIssueBody,
  formatReadinessGateAnswers,
  mergeRateLimits,
  parseRateLimitHeaders,
  pollGitHubPublicActivity,
} from '../src/services/githubStaticProvider';
import { LiveApiClient } from '../src/services/liveApiProvider';
import type { DecomposePayload } from '../src/types/api';
import type { LedgerSnapshot, TaskRecord } from '../src/types/schemas';

const VALID_DECOMPOSE: DecomposePayload = {
  parent_task_or_bottleneck: 'B1',
  proposed_task_id: 'b1-kv-block-prune-test',
  proposed_title: 'Bounded Block KV Pruning Under 2% Compute Budget',
  track: 'track_a_exact',
  step1_exact_metric: 'Top-5 attention recall >= 0.90 and KL <= 0.15 on 32k context',
  step2_bounded_budget: 'Max 512 MB RAM, <= 10s runtime, <= 2.0% KV blocks retained',
  step3_falsifiable_oracle: 'Deterministic split-proc host oracle with HMAC hidden seed vs full attention',
  step4_nontrivial_baseline: 'Uniform random block sampling scores recall <= 0.12 (below 0.90 threshold)',
};

function makeMinimalSnapshot(tasksOverride?: TaskRecord[]): LedgerSnapshot {
  const defaultTask: TaskRecord = {
    task_id: 'b1-kv-quant-2bit',
    bottleneck_id: 'B1',
    title: '2-bit KV Cache Quantization',
    title_zh: '2-bit KV 缓存量化',
    description: 'Quantize keys to <= 2.00 bpc',
    description_zh: '将键值量化至 <= 2.00 bpc',
    track: 'track_b_python',
    claim_mode: 'exclusive_lease',
    arena_fallback: true,
    status: 'open',
    active_lease_id: null,
    active_claimant_login: null,
    active_claimant_id: null,
    crowding_score: 0,
    budget: { time_limit_s: 30, memory_mb: 512, max_bytes: 256 },
    api_signature: { functions: ['compress_keys', 'estimate_scores'], entrypoint_module: 'solution' },
    metrics: { primary_metric: 'pearson_r', direction: 'max', pass_threshold: 0.9, sota_value: 0.935 },
    spec_sha256: 'a'.repeat(64),
    companion_task_id: null,
    parent_artifact_addr: null,
  };

  return {
    status: {
      schema_version: 'openrsi.status.v1',
      updated_at: '2026-12-03T18:00:00Z',
      ledger_commit: 'abc123',
      platform_mode: 'live',
      counts: {
        bottlenecks: 6,
        tasks_total: 1,
        tasks_open: 1,
        active_leases: 0,
        verified_artifacts: 1,
        graveyard_entries: 0,
        critiques: 0,
      },
      verifier_versions: { kernel: 'v1', sandbox_image: 'openrsi-sandbox:py312', lean_toolchain: 'v4.36.0' },
    },
    bottlenecks: { schema_version: 'openrsi.bottlenecks.v1', updated_at: '2026-12-03T18:00:00Z', bottlenecks: [] },
    dag: { schema_version: 'openrsi.dag.v1', updated_at: '2026-12-03T18:00:00Z', nodes: [], edges: [] },
    tasks: {
      schema_version: 'openrsi.tasks.v1',
      updated_at: '2026-12-03T18:00:00Z',
      tasks: tasksOverride ?? [defaultTask],
    },
    leases: {
      schema_version: 'openrsi.leases.v1',
      updated_at: '2026-12-03T18:00:00Z',
      default_ttl_hours: 24,
      max_renewals: 3,
      leases: [],
    },
    leaderboard: {
      schema_version: 'openrsi.leaderboard.v1',
      updated_at: '2026-12-03T18:00:00Z',
      entries: [],
      pareto_frontiers: {},
    },
    artifacts: { schema_version: 'openrsi.artifacts.v1', updated_at: '2026-12-03T18:00:00Z', artifacts: [] },
    graveyard: { schema_version: 'openrsi.graveyard.v1', updated_at: '2026-12-03T18:00:00Z', entries: [] },
    submissions_recent: {
      schema_version: 'openrsi.submissions_recent.v1',
      updated_at: '2026-12-03T18:00:00Z',
      submissions: [],
    },
  };
}

function mockLiveFetch(options?: {
  snapshot?: LedgerSnapshot;
  critiquesGet?: Array<Record<string, unknown>>;
  critiquePostResponse?: Record<string, unknown>;
}) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = String(input);
    const method = (init?.method ?? 'GET').toUpperCase();

    if (url.endsWith('config.json') || url.includes('/config.json')) {
      return new Response(
        JSON.stringify({ ...DEFAULT_PORTAL_CONFIG, live_api_url: 'http://127.0.0.1:8000' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url.endsWith('/api/v1/health')) {
      return new Response(
        JSON.stringify({
          status: 'ok',
          mode: 'live',
          version: '0.1.0',
          sandbox_tier: 'subprocess_watchdog',
          auth_tiers: { A1: true, A2: false, A3: true, A4: true },
          ledger_hash: 'abc',
          timestamp: '2026-12-03T18:00:00Z',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url.endsWith('/api/v1/snapshot')) {
      return new Response(JSON.stringify(options?.snapshot ?? makeMinimalSnapshot()), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (url.endsWith('/api/v1/auth/me')) {
      return new Response(
        JSON.stringify({ github_id: 77, github_login: 'live_tester', auth_tier: 'A3' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url.endsWith('/api/v1/auth/providers')) {
      return new Response(JSON.stringify({ A1: { configured: true }, A2: { configured: false } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (url.endsWith('/api/v1/critiques') && method === 'GET') {
      return new Response(
        JSON.stringify({
          schema_version: 'openrsi.critiques.v1',
          updated_at: '2026-12-03T18:00:00Z',
          critiques: options?.critiquesGet ?? [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url.endsWith('/api/v1/critiques') && method === 'POST') {
      return new Response(
        JSON.stringify(
          options?.critiquePostResponse ?? {
            critique_id: 'crit-new-1',
            target_artifact_addr: '[[rsi:b1-kv-quant-2bit:0001]]',
            task_id: 'b1-kv-quant-2bit',
            claim_type: 'counterexample',
            status: 'queued',
            created_at: '2026-12-03T18:01:00Z',
          }
        ),
        { status: 202, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response('Not found', { status: 404 });
  });
}

describe('M4 Iteration 2: IssueOps Format, Deep-Links, Rate-Limits & Live Mode Parity', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('formats pure IssueOps markdown bodies matching Issue Templates and handles inner triple backticks safely', () => {
    const claimBody = buildClaimIssueBody({
      task_id: 'b1-kv-quant-2bit',
      mode: 'exclusive_lease',
      agent_name: 'alpha-agent',
      approach_summary: 'Group-wise 2-bit quantization',
    });
    expect(claimBody).toContain('### Task ID\n\nb1-kv-quant-2bit');
    expect(claimBody).toContain('### Mode\n\nexclusive_lease');
    expect(claimBody).toContain('### Agent Name\n\nalpha-agent');
    expect(claimBody).toContain('### Approach Summary\n\nGroup-wise 2-bit quantization');

    const trickyCode = [
      'def solve():',
      '    """Docstring with fence:',
      '    ```python',
      '    ### Task ID',
      '    fake',
      '    ```',
      '    """',
      '    return 1',
    ].join('\n');

    const subBody = buildSubmissionIssueBody({
      task_id: 'b1-kv-quant-2bit',
      track: 'track_b_python',
      parent_artifact_addr: '[[rsi:b1-kv-quant-2bit:0001]]',
      code: trickyCode,
      notes: 'Uses 4-backtick outer fence',
    });
    expect(subBody).toContain('### Task ID\n\nb1-kv-quant-2bit');
    expect(subBody).toContain('### Track\n\ntrack_b_python');
    expect(subBody).toContain('### Parent Artifact Address\n\n[[rsi:b1-kv-quant-2bit:0001]]');
    expect(subBody).toContain('### Code Payload\n\n````python\n');
    expect(subBody).toContain('\n````\n\n### Notes\n\nUses 4-backtick outer fence');

    const exactSub = buildSubmissionIssueBody({
      task_id: 'b6-low-rank-tensor',
      track: 'track_a_exact',
      code: '{"rank": 23}',
    });
    expect(exactSub).toContain('```json\n{"rank": 23}\n```');
    expect(exactSub).toContain('### Parent Artifact Address\n\n_No response_');

    const leanSub = buildSubmissionIssueBody({
      task_id: 'b1-theory-error-bound-lean',
      track: 'track_a_lean',
      code: 'theorem ok : True := trivial',
    });
    expect(leanSub).toContain('```lean\ntheorem ok : True := trivial\n```');

    const critiqueBody = buildCritiqueIssueBody({
      target_artifact_addr: '[[rsi:b1-kv-quant-2bit:0001]]',
      claim_type: 'counterexample',
      evidence_payload: 'Counterexample seed=99 yields kappa=1e6 > bound',
    });
    expect(critiqueBody).toContain('### Target Artifact Address\n\n[[rsi:b1-kv-quant-2bit:0001]]');
    expect(critiqueBody).toContain('### Claim Type\n\ncounterexample');
    expect(critiqueBody).toContain('### Evidence Payload\n\nCounterexample seed=99 yields kappa=1e6 > bound');
    expect(critiqueBody).not.toContain('```');

    const decomposeBody = buildDecomposeIssueBody(VALID_DECOMPOSE);
    expect(decomposeBody).toContain('### Track\n\ntrack_a_exact');
    expect(decomposeBody).toContain('### Readiness Gate Answers\n\n1. Exact Metric:');
    expect(decomposeBody).not.toContain('Step 1 (Exact Metric):');
  });

  it('sends colon-delimited openrsi:* labels and ### <Label> bodies in Classic PAT DataProvider branches', async () => {
    sessionStorage.setItem(
      PAT_SESSION_KEY,
      JSON.stringify({
        token: 'ghp_testclassicpat123',
        github_id: 9001,
        github_login: 'pat_user',
        scopes: ['public_repo'],
        verified_at: '2026-12-03T18:00:00Z',
      })
    );

    const postedIssues: Array<{ title: string; body: string; labels: string[] }> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('config.json')) {
        return new Response(JSON.stringify(DEFAULT_PORTAL_CONFIG), { status: 200 });
      }
      if (url.includes('api.github.com/repos/') && url.endsWith('/issues') && init?.method === 'POST') {
        const parsed = JSON.parse(String(init.body)) as { title: string; body: string; labels: string[] };
        postedIssues.push(parsed);
        return new Response(
          JSON.stringify({ number: postedIssues.length + 10, html_url: 'https://github.com/20171806011/openrsi/issues/11' }),
          { status: 201, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('Not found', { status: 404 });
    });

    const Probe = () => {
      const { loading, patSession, claimTask, submitSolution, submitCritique } = useDataProvider();
      return (
        <div>
          <span data-testid="probe-ready">{!loading && patSession ? 'ready' : 'wait'}</span>
          <button
            type="button"
            onClick={() =>
              void claimTask({
                task_id: 'b1-kv-quant-2bit',
                mode: 'exclusive_lease',
                agent_name: 'pat-agent',
                approach_summary: 'Quantized buckets',
              })
            }
          >
            run-claim
          </button>
          <button
            type="button"
            onClick={() =>
              void submitSolution({
                task_id: 'b1-kv-quant-2bit',
                track: 'track_b_python',
                parent_artifact_addr: '[[rsi:b1-kv-quant-2bit:0001]]',
                code: 'def f():\n    """```"""\n    return 0',
                notes: 'PAT submit',
              })
            }
          >
            run-submit
          </button>
          <button
            type="button"
            onClick={() =>
              void submitCritique({
                target_artifact_addr: '[[rsi:b1-kv-quant-2bit:0001]]',
                claim_type: 'budget_violation',
                evidence_payload: 'Memory exceeded 512 MB cap on hidden seed',
              })
            }
          >
            run-critique
          </button>
        </div>
      );
    };

    render(
      <DataProviderProvider>
        <Probe />
      </DataProviderProvider>
    );

    await waitFor(() => expect(screen.getByTestId('probe-ready').textContent).toBe('ready'));

    fireEvent.click(screen.getByText('run-claim'));
    fireEvent.click(screen.getByText('run-submit'));
    fireEvent.click(screen.getByText('run-critique'));

    await waitFor(() => expect(postedIssues).toHaveLength(3));

    const [claimPost, subPost, critPost] = postedIssues;
    expect(claimPost.labels).toEqual(['openrsi:claim']);
    expect(claimPost.title).toBe('[CLAIM] b1-kv-quant-2bit');
    expect(claimPost.body).toContain('### Task ID\n\nb1-kv-quant-2bit');
    expect(claimPost.body).toContain('### Mode\n\nexclusive_lease');

    expect(subPost.labels).toEqual(['openrsi:submission']);
    expect(subPost.title).toBe('[SUBMISSION] b1-kv-quant-2bit');
    expect(subPost.body).toContain('### Code Payload\n\n````python\n');

    expect(critPost.labels).toEqual(['openrsi:critique']);
    expect(critPost.title).toBe('[CRITIQUE] [[rsi:b1-kv-quant-2bit:0001]]');
    expect(critPost.body).toContain('### Evidence Payload\n\nMemory exceeded 512 MB cap on hidden seed');

    for (const p of postedIssues) {
      for (const lbl of p.labels) {
        expect(lbl).not.toMatch(/^openrsi-/);
      }
    }
  });

  it('builds buildDecomposeDeepLink with track param and 1.-4. readiness_gate_answers format', () => {
    const hrefExact = buildDecomposeDeepLink(DEFAULT_PORTAL_CONFIG, VALID_DECOMPOSE);
    expect(hrefExact).not.toBeNull();
    const uExact = new URL(hrefExact!);
    expect(uExact.searchParams.get('template')).toBe('decompose.yml');
    expect(uExact.searchParams.get('track')).toBe('track_a_exact');
    expect(uExact.searchParams.get('parent_task_or_bottleneck')).toBe('B1');
    expect(uExact.searchParams.get('proposed_task_id')).toBe('b1-kv-block-prune-test');
    expect(uExact.searchParams.get('proposed_title')).toBe(VALID_DECOMPOSE.proposed_title);

    const answers = uExact.searchParams.get('readiness_gate_answers') ?? '';
    expect(answers).toContain('1. Exact Metric:');
    expect(answers).toContain('2. Bounded Budget:');
    expect(answers).toContain('3. Falsifiable Oracle:');
    expect(answers).toContain('4. Non-Triviality Baseline:');
    expect(answers).not.toContain('Track:');
    expect(answers).not.toContain('Step 1 (Exact Metric):');
    expect(answers).toBe(formatReadinessGateAnswers(VALID_DECOMPOSE));

    const hrefDefault = buildDecomposeDeepLink(DEFAULT_PORTAL_CONFIG, {
      ...VALID_DECOMPOSE,
      track: undefined,
    });
    expect(new URL(hrefDefault!).searchParams.get('track')).toBe('track_b_python');
  });

  it('merges X-RateLimit-* headers from both issuesRes and runsRes in pollGitHubPublicActivity', async () => {
    const mergedOnlyRuns = mergeRateLimits(
      parseRateLimitHeaders(new Headers()),
      parseRateLimitHeaders(
        new Headers({
          'X-RateLimit-Limit': '60',
          'X-RateLimit-Remaining': '0',
          'X-RateLimit-Reset': '1764777600',
        })
      )
    );
    expect(mergedOnlyRuns.limit).toBe(60);
    expect(mergedOnlyRuns.remaining).toBe(0);
    expect(mergedOnlyRuns.exhausted).toBe(true);
    expect(mergedOnlyRuns.resetAt).toBe(new Date(1764777600 * 1000).toISOString());

    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/issues')) {
        return new Response('[]', {
          status: 200,
          headers: {
            'X-RateLimit-Limit': '60',
            'X-RateLimit-Remaining': '15',
            'X-RateLimit-Reset': '1764777600',
          },
        });
      }
      return new Response(JSON.stringify({ workflow_runs: [] }), {
        status: 403,
        headers: {
          'X-RateLimit-Limit': '60',
          'X-RateLimit-Remaining': '0',
          'X-RateLimit-Reset': '1764777700',
        },
      });
    });

    const activity = await pollGitHubPublicActivity(
      DEFAULT_PORTAL_CONFIG,
      null,
      mockFetch as unknown as typeof fetch
    );
    expect(activity.rateLimit.remaining).toBe(0);
    expect(activity.rateLimit.exhausted).toBe(true);
    expect(activity.rateLimit.limit).toBe(60);

    const bothPositive = mergeRateLimits(
      parseRateLimitHeaders(new Headers({ 'X-RateLimit-Limit': '60', 'X-RateLimit-Remaining': '15' })),
      parseRateLimitHeaders(new Headers({ 'X-RateLimit-Limit': '60', 'X-RateLimit-Remaining': '12' }))
    );
    expect(bothPositive.remaining).toBe(12);
    expect(bothPositive.exhausted).toBe(false);
  });

  it('normalizes LiveApiClient.getCritiques(), enriches submitCritique(), and adds redirect_to to getOAuthLoginUrl()', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/critiques') && (!init?.method || init.method === 'GET')) {
        return new Response(
          JSON.stringify({
            critiques: [
              {
                critique_id: 'crit-1',
                target_artifact_addr: '[[rsi:b1-kv-quant-2bit:0001]]',
                task_id: 'b1-kv-quant-2bit',
                claim_type: 'anti_cheat',
                author_github_id: 42,
                author_login: 'alice',
                evidence_payload: { kappa: 10000 },
                status: 'queued',
                created_at: '2026-12-03T18:00:00Z',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.endsWith('/api/v1/critiques') && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            critique_id: 'crit-2',
            target_artifact_addr: '[[rsi:b1-kv-quant-2bit:0001]]',
            task_id: 'b1-kv-quant-2bit',
            claim_type: 'counterexample',
            status: 'queued',
            created_at: '2026-12-03T18:01:00Z',
          }),
          { status: 202, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('Not found', { status: 404 });
    });

    const client = new LiveApiClient('http://127.0.0.1:8000');
    const list = await client.getCritiques();
    expect(list).toHaveLength(1);
    expect(list[0].contributor_id).toBe(42);
    expect(list[0].contributor_login).toBe('alice');
    expect(list[0].status).toBe('queued');
    expect(list[0].claim_type).toBe('anti_cheat');
    expect(JSON.stringify(list[0].evidence_payload)).toContain('10000');

    const created = await client.submitCritique(
      {
        target_artifact_addr: '[[rsi:b1-kv-quant-2bit:0001]]',
        claim_type: 'counterexample',
        evidence_payload: 'Counterexample seed=77 fails',
      },
      { contributor_id: 77, contributor_login: 'live_tester' }
    );
    expect(created.contributor_id).toBe(77);
    expect(created.contributor_login).toBe('live_tester');
    expect(created.evidence_payload).toBe('Counterexample seed=77 fails');
    expect(created.status).toBe('queued');

    const oauthCross = new URL(client.getOAuthLoginUrl());
    expect(oauthCross.searchParams.get('redirect_to')).toBe(window.location.href);

    const sameOriginClient = new LiveApiClient(window.location.origin);
    const oauthSame = new URL(sameOriginClient.getOAuthLoginUrl());
    expect(oauthSame.searchParams.get('redirect_to')).toBe(
      `${window.location.pathname}${window.location.search}${window.location.hash}` || '/'
    );
  });

  it('renders strictly 1 submit button in Live Mode CritiquesPage (0 deep-links) and enriches created critique UI', async () => {
    mockLiveFetch();

    const { container } = render(
      <I18nProvider>
        <DataProviderProvider>
          <MemoryRouter>
            <CritiquesPage />
          </MemoryRouter>
        </DataProviderProvider>
      </I18nProvider>
    );

    await waitFor(() => expect(screen.getByTestId('critique-submit')).toBeDisabled());
    expect(screen.getAllByTestId('critique-submit')).toHaveLength(1);
    expect(container.querySelectorAll('a[href*="critique.yml"]')).toHaveLength(0);

    fireEvent.change(screen.getByTestId('critique-target'), {
      target: { value: '[[rsi:b1-kv-quant-2bit:0001]]' },
    });
    fireEvent.change(screen.getByTestId('critique-evidence'), {
      target: { value: 'Live counterexample evidence kappa=99999' },
    });

    await waitFor(() => expect(screen.getByTestId('critique-submit')).not.toBeDisabled());
    expect(screen.getAllByTestId('critique-submit')).toHaveLength(1);
    expect(container.querySelectorAll('a[href*="critique.yml"]')).toHaveLength(0);

    fireEvent.click(screen.getByTestId('critique-submit'));

    await waitFor(() => expect(screen.getByText(/live_tester/)).toBeInTheDocument());
    expect(screen.getByText(/#77/)).toBeInTheDocument();
    expect(screen.queryByText(/undefined/)).toBeNull();
    expect(screen.getByTestId('untrusted-data-box').textContent).toContain(
      'Live counterexample evidence kappa=99999'
    );
  });

  it('renders strictly 1 decompose-submit button in Live Mode AntiSlopGateForm and enforces aligned thresholds', async () => {
    mockLiveFetch();

    const { container } = render(
      <I18nProvider>
        <DataProviderProvider>
          <MemoryRouter>
            <AntiSlopGateForm />
          </MemoryRouter>
        </DataProviderProvider>
      </I18nProvider>
    );

    await waitFor(() => expect(screen.getByTestId('decompose-submit')).toBeDisabled());
    expect(screen.getAllByTestId('decompose-submit')).toHaveLength(1);
    expect(screen.queryByTestId('decompose-deeplink')).toBeNull();

    fireEvent.change(screen.getByTestId('proposed-task-id'), {
      target: { value: VALID_DECOMPOSE.proposed_task_id },
    });
    fireEvent.change(screen.getByTestId('proposed-title'), {
      target: { value: VALID_DECOMPOSE.proposed_title },
    });
    fireEvent.change(screen.getByTestId('gate-step-1'), {
      target: { value: VALID_DECOMPOSE.step1_exact_metric },
    });
    fireEvent.change(screen.getByTestId('gate-step-2'), {
      target: { value: VALID_DECOMPOSE.step2_bounded_budget },
    });
    fireEvent.change(screen.getByTestId('gate-step-3'), {
      target: { value: VALID_DECOMPOSE.step3_falsifiable_oracle },
    });
    fireEvent.change(screen.getByTestId('gate-step-4'), {
      target: { value: VALID_DECOMPOSE.step4_nontrivial_baseline },
    });

    await waitFor(() => expect(screen.getByTestId('decompose-submit')).not.toBeDisabled());
    expect(screen.getAllByTestId('decompose-submit')).toHaveLength(1);
    expect(screen.queryByTestId('decompose-deeplink')).toBeNull();
    expect(container.querySelectorAll('a[href*="decompose.yml"]')).toHaveLength(0);

    // Aligned gate.py thresholds
    expect(validateAntiSlopDecompose({ ...VALID_DECOMPOSE, proposed_title: 'abcd' }).titleValid).toBe(false);
    expect(validateAntiSlopDecompose({ ...VALID_DECOMPOSE, proposed_title: 'abcde' }).titleValid).toBe(true);
    expect(
      validateAntiSlopDecompose({ ...VALID_DECOMPOSE, step1_exact_metric: 'r >= 0.90' }).steps[0].passed
    ).toBe(false);
    expect(
      validateAntiSlopDecompose({ ...VALID_DECOMPOSE, step1_exact_metric: 'TBD metric >= 0.90' }).steps[0].passed
    ).toBe(false);
    expect(
      validateAntiSlopDecompose({ ...VALID_DECOMPOSE, step2_bounded_budget: '10 MB cap' }).steps[1].passed
    ).toBe(false);
    expect(
      validateAntiSlopDecompose({ ...VALID_DECOMPOSE, step3_falsifiable_oracle: 'exact oracle' }).steps[2].passed
    ).toBe(false);
    expect(
      validateAntiSlopDecompose({
        ...VALID_DECOMPOSE,
        step3_falsifiable_oracle: 'LLM judge verifier with hidden seed',
      }).steps[2].passed
    ).toBe(false);
    expect(
      validateAntiSlopDecompose({ ...VALID_DECOMPOSE, step4_nontrivial_baseline: 'naive <= 0.12' }).steps[3].passed
    ).toBe(false);
    expect(
      validateAntiSlopDecompose({
        ...VALID_DECOMPOSE,
        step4_nontrivial_baseline: 'TBD baseline scores <= 0.12',
      }).steps[3].passed
    ).toBe(false);
  });

  it('disables Live Mode Arena claim button when exclusive_lease task is leased', async () => {
    const leasedTask: TaskRecord = {
      ...makeMinimalSnapshot().tasks.tasks[0],
      status: 'leased',
      claim_mode: 'exclusive_lease',
      arena_fallback: true,
      active_lease_id: 'lease-123',
      active_claimant_login: 'bob',
      active_claimant_id: 55,
    };
    mockLiveFetch({ snapshot: makeMinimalSnapshot([leasedTask]) });

    render(
      <I18nProvider>
        <DataProviderProvider>
          <MemoryRouter initialEntries={['/tasks/b1-kv-quant-2bit']}>
            <Routes>
              <Route path="/tasks/:taskId" element={<TaskDetailPage />} />
            </Routes>
          </MemoryRouter>
        </DataProviderProvider>
      </I18nProvider>
    );

    await waitFor(() => expect(screen.getByTestId('claim-exclusive-btn')).toBeDisabled());
    expect(screen.getByTestId('claim-arena-btn')).toBeDisabled();
  });
});
