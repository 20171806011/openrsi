import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import {
  clearPatSession,
  getStoredPatSession,
  validateAndStoreClassicPat,
  type PatValidationResult,
  type StoredPatSession,
} from '../security/patGuard';
import type {
  AuthProviderInfo,
  AuthenticatedUser,
  ClaimRequest,
  CritiqueInput,
  CritiqueRecord,
  DecomposePayload,
  DualHelixFormat,
  GitHubIssueSummary,
  GitHubRateLimit,
  GitHubWorkflowRunSummary,
  HealthStatus,
  LedgerSliceKey,
  SliceLoadStatus,
  SseTelemetryEvent,
  SubmitSolutionRequest,
  SubmitSolutionResponse,
} from '../types/api';
import type { LedgerSnapshot, PlatformMode, PortalConfig } from '../types/schemas';
import {
  DEFAULT_PORTAL_CONFIG,
  bootstrapDualMode,
  getForcedStaticMode,
  getLiveApiOverride,
  setForcedStaticMode,
  setLiveApiOverride,
} from './bootstrap';
import { synthesizeDualHelix, triggerTextDownload } from './dualHelixExport';
import {
  buildClaimDeepLink,
  buildClaimIssueBody,
  buildCritiqueDeepLink,
  buildCritiqueIssueBody,
  buildDecomposeDeepLink,
  buildSubmissionDeepLink,
  buildSubmissionIssueBody,
  createGitHubIssueWithPat,
  fetchStaticJoinText,
  loadStaticLedgerPartialTolerant,
  pollGitHubPublicActivity,
  postGitHubIssueCommentWithPat,
} from './githubStaticProvider';
import { LiveApiClient } from './liveApiProvider';

interface DataProviderContextValue {
  config: PortalConfig;
  mode: PlatformMode;
  effectiveLiveApiUrl: string;
  forcedStatic: boolean;
  health: HealthStatus | null;
  fallbackReason: string | null;
  loading: boolean;
  snapshot: Partial<LedgerSnapshot>;
  sliceStatuses: Record<LedgerSliceKey, SliceLoadStatus>;
  critiques: CritiqueRecord[];
  joinText: string;
  user: AuthenticatedUser | null;
  patSession: StoredPatSession | null;
  authProviders: AuthProviderInfo[];
  rateLimit: GitHubRateLimit;
  ghIssues: GitHubIssueSummary[];
  ghRuns: GitHubWorkflowRunSummary[];
  sseEvents: SseTelemetryEvent[];
  activeSubmissionId: string | null;
  liveClient: LiveApiClient | null;
  refreshData: () => Promise<void>;
  rebootstrap: (overrideUrl?: string, forceStatic?: boolean) => Promise<void>;
  saveClassicPat: (raw: string) => Promise<PatValidationResult>;
  logout: () => Promise<void>;
  refreshLiveMe: () => Promise<void>;
  claimTask: (req: ClaimRequest) => Promise<{ ok: boolean; message: string; deepLink?: string | null }>;
  renewOrReleaseLease: (
    leaseId: string,
    taskId: string,
    action: 'renew' | 'release',
    issueNumber: number | null
  ) => Promise<{ ok: boolean; message: string }>;
  submitSolution: (req: SubmitSolutionRequest) => Promise<SubmitSolutionResponse>;
  submitCritique: (input: CritiqueInput) => Promise<{ ok: boolean; message: string }>;
  validateDecomposeRemote: (payload: DecomposePayload) => Promise<{ passed: boolean; errors?: string[] }>;
  createDecomposeLive: (payload: DecomposePayload) => Promise<void>;
  exportDualHelix: (format: DualHelixFormat) => Promise<void>;
  pollGitHubActivity: () => Promise<void>;
  loadJoinText: () => Promise<string>;
  getDeepLinks: {
    claim: (req: ClaimRequest) => string | null;
    submission: (req: SubmitSolutionRequest) => string | null;
    critique: (input: CritiqueInput) => string | null;
    decompose: (payload: DecomposePayload) => string | null;
  };
}

const DataProviderContext = createContext<DataProviderContextValue | null>(null);

const INITIAL_SLICE_STATUSES: Record<LedgerSliceKey, SliceLoadStatus> = {
  status: { key: 'status', ok: false, error: null, loadedAt: null },
  bottlenecks: { key: 'bottlenecks', ok: false, error: null, loadedAt: null },
  dag: { key: 'dag', ok: false, error: null, loadedAt: null },
  tasks: { key: 'tasks', ok: false, error: null, loadedAt: null },
  leases: { key: 'leases', ok: false, error: null, loadedAt: null },
  leaderboard: { key: 'leaderboard', ok: false, error: null, loadedAt: null },
  artifacts: { key: 'artifacts', ok: false, error: null, loadedAt: null },
  graveyard: { key: 'graveyard', ok: false, error: null, loadedAt: null },
  submissions_recent: { key: 'submissions_recent', ok: false, error: null, loadedAt: null },
};

export const DataProviderProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [config, setConfig] = useState<PortalConfig>(DEFAULT_PORTAL_CONFIG);
  const [mode, setMode] = useState<PlatformMode>('github_native');
  const [effectiveLiveApiUrl, setEffectiveLiveApiUrl] = useState<string>('');
  const [forcedStatic, setForcedStatic] = useState<boolean>(getForcedStaticMode);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [fallbackReason, setFallbackReason] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [snapshot, setSnapshot] = useState<Partial<LedgerSnapshot>>({});
  const [sliceStatuses, setSliceStatuses] = useState<Record<LedgerSliceKey, SliceLoadStatus>>(INITIAL_SLICE_STATUSES);
  const [critiques, setCritiques] = useState<CritiqueRecord[]>([]);
  const [joinText, setJoinText] = useState<string>('');
  const [patSession, setPatSession] = useState<StoredPatSession | null>(getStoredPatSession);
  const [liveUser, setLiveUser] = useState<AuthenticatedUser | null>(null);
  const [authProviders, setAuthProviders] = useState<AuthProviderInfo[]>([]);
  const [rateLimit, setRateLimit] = useState<GitHubRateLimit>({
    limit: null,
    remaining: null,
    resetAt: null,
    exhausted: false,
  });
  const [ghIssues, setGhIssues] = useState<GitHubIssueSummary[]>([]);
  const [ghRuns, setGhRuns] = useState<GitHubWorkflowRunSummary[]>([]);
  const [sseEvents, setSseEvents] = useState<SseTelemetryEvent[]>([]);
  const [activeSubmissionId, setActiveSubmissionId] = useState<string | null>(null);

  const liveClientRef = useRef<LiveApiClient | null>(null);
  const sseCleanupRef = useRef<(() => void) | null>(null);

  const loadDataForMode = useCallback(async (targetMode: PlatformMode, client: LiveApiClient | null) => {
    setLoading(true);
    if (targetMode === 'live' && client) {
      try {
        const snap = await client.getSnapshot();
        const now = new Date().toISOString();
        const nextStatuses = { ...INITIAL_SLICE_STATUSES };
        (Object.keys(nextStatuses) as LedgerSliceKey[]).forEach((k) => {
          nextStatuses[k] = { key: k, ok: true, error: null, loadedAt: now };
        });
        setSnapshot(snap);
        setSliceStatuses(nextStatuses);

        const [me, providers, critiqueList] = await Promise.allSettled([
          client.getMe(),
          client.getAuthProviders(),
          client.getCritiques(),
        ]);
        if (me.status === 'fulfilled') setLiveUser(me.value);
        if (providers.status === 'fulfilled') setAuthProviders(providers.value);
        if (critiqueList.status === 'fulfilled') setCritiques(critiqueList.value);
        setLoading(false);
        return;
      } catch (err) {
        // Fallback smoothly to static slices if snapshot fails
        setMode('github_native');
        setFallbackReason(err instanceof Error ? err.message : 'Live snapshot unreachable');
      }
    }

    const staticRes = await loadStaticLedgerPartialTolerant();
    setSnapshot(staticRes.snapshot);
    setSliceStatuses(staticRes.sliceStatuses);
    setLoading(false);
  }, []);

  const runBootstrap = useCallback(async () => {
    setLoading(true);
    const res = await bootstrapDualMode();
    setConfig(res.config);
    setMode(res.mode);
    setEffectiveLiveApiUrl(res.effectiveLiveApiUrl);
    setForcedStatic(res.forcedStatic);
    setHealth(res.health);
    setFallbackReason(res.fallbackReason);

    const client = res.mode === 'live' && res.effectiveLiveApiUrl ? new LiveApiClient(res.effectiveLiveApiUrl) : null;
    liveClientRef.current = client;
    await loadDataForMode(res.mode, client);
  }, [loadDataForMode]);

  useEffect(() => {
    void runBootstrap();
    return () => {
      sseCleanupRef.current?.();
    };
  }, [runBootstrap]);

  const refreshData = useCallback(async () => {
    await loadDataForMode(mode, liveClientRef.current);
  }, [loadDataForMode, mode]);

  const rebootstrap = useCallback(
    async (overrideUrl?: string, forceStaticVal?: boolean) => {
      if (overrideUrl !== undefined) setLiveApiOverride(overrideUrl);
      if (forceStaticVal !== undefined) setForcedStaticMode(forceStaticVal);
      await runBootstrap();
    },
    [runBootstrap]
  );

  const saveClassicPat = useCallback(async (raw: string): Promise<PatValidationResult> => {
    const res = await validateAndStoreClassicPat(raw);
    if (res.ok) {
      setPatSession(res.session);
    }
    return res;
  }, []);

  const refreshLiveMe = useCallback(async () => {
    if (liveClientRef.current) {
      const me = await liveClientRef.current.getMe();
      setLiveUser(me);
    }
  }, []);

  const logout = useCallback(async () => {
    clearPatSession();
    setPatSession(null);
    if (liveClientRef.current) {
      try {
        await liveClientRef.current.logout();
      } catch {
        // ignore
      }
      setLiveUser(null);
    }
  }, []);

  const user = useMemo<AuthenticatedUser | null>(() => {
    if (mode === 'live' && liveUser) return liveUser;
    if (patSession) {
      return {
        github_id: patSession.github_id,
        github_login: patSession.github_login,
        auth_tier: 'pat',
        scopes: patSession.scopes,
      };
    }
    return null;
  }, [liveUser, mode, patSession]);

  const claimTask = useCallback(
    async (req: ClaimRequest) => {
      if (mode === 'live' && liveClientRef.current) {
        const lease = await liveClientRef.current.claimTask(req);
        await refreshData();
        return { ok: true, message: `Claimed lease ${lease.lease_id}` };
      }
      if (patSession) {
        const body = buildClaimIssueBody(req);
        const created = await createGitHubIssueWithPat(
          config,
          patSession.token,
          `[CLAIM] ${req.task_id}`,
          body,
          ['openrsi:claim']
        );
        return { ok: true, message: `Created Claim Issue #${created.number}`, deepLink: created.html_url };
      }
      const deepLink = buildClaimDeepLink(config, req);
      return { ok: true, message: 'Ready via Zero-PAT Deep-Link', deepLink };
    },
    [config, mode, patSession, refreshData]
  );

  const renewOrReleaseLease = useCallback(
    async (leaseId: string, taskId: string, action: 'renew' | 'release', issueNumber: number | null) => {
      if (mode === 'live' && liveClientRef.current) {
        if (action === 'renew') {
          await liveClientRef.current.renewLease(leaseId);
        } else {
          await liveClientRef.current.releaseLease(leaseId);
        }
        await refreshData();
        return { ok: true, message: `Lease ${leaseId} ${action}d.` };
      }
      const cmd = action === 'renew' ? `/openrsi-renew ${taskId}` : `/openrsi-release ${taskId}`;
      if (patSession && issueNumber) {
        await postGitHubIssueCommentWithPat(config, patSession.token, issueNumber, cmd);
        return { ok: true, message: `Posted ${cmd} on Issue #${issueNumber}` };
      }
      return { ok: true, message: `Copy command: ${cmd}` };
    },
    [config, mode, patSession, refreshData]
  );

  const submitSolution = useCallback(
    async (req: SubmitSolutionRequest): Promise<SubmitSolutionResponse> => {
      if (mode === 'live' && liveClientRef.current) {
        const res = await liveClientRef.current.submitSolution(req);
        setActiveSubmissionId(res.submission_id);
        setSseEvents([
          {
            type: 'status',
            timestamp: new Date().toISOString(),
            message: `Queued ${res.submission_id}`,
          },
        ]);
        sseCleanupRef.current?.();
        sseCleanupRef.current = liveClientRef.current.openSubmissionStream(
          res.submission_id,
          (evt) => {
            setSseEvents((prev) => [...prev, evt]);
          },
          () => {
            void refreshData();
          }
        );
        return res;
      }
      if (patSession) {
        const body = buildSubmissionIssueBody(req);
        const created = await createGitHubIssueWithPat(
          config,
          patSession.token,
          `[SUBMISSION] ${req.task_id}`,
          body,
          ['openrsi:submission']
        );
        return {
          submission_id: `gh-issue-${created.number}`,
          status: 'submitted_github_issue',
          issue_url: created.html_url,
        };
      }
      const deepLink = buildSubmissionDeepLink(config, req);
      return {
        submission_id: 'zero-pat-deeplink',
        status: 'ready_for_github_issue',
        issue_url: deepLink ?? undefined,
      };
    },
    [config, mode, patSession, refreshData]
  );

  const submitCritique = useCallback(
    async (input: CritiqueInput) => {
      if (mode === 'live' && liveClientRef.current) {
        const created = await liveClientRef.current.submitCritique(input, {
          contributor_id: liveUser?.github_id ?? user?.github_id,
          contributor_login: liveUser?.github_login ?? user?.github_login,
        });
        setCritiques((prev) => [created, ...prev]);
        return { ok: true, message: `Critique ${created.critique_id} submitted.` };
      }
      if (patSession) {
        const body = buildCritiqueIssueBody(input);
        const created = await createGitHubIssueWithPat(
          config,
          patSession.token,
          `[CRITIQUE] ${input.target_artifact_addr}`,
          body,
          ['openrsi:critique']
        );
        return { ok: true, message: `Created Critique Issue #${created.number}` };
      }
      return { ok: true, message: 'Use Zero-PAT Critique Deep-Link.' };
    },
    [config, liveUser, mode, patSession, user]
  );

  const validateDecomposeRemote = useCallback(
    async (payload: DecomposePayload) => {
      if (mode === 'live' && liveClientRef.current) {
        return await liveClientRef.current.validateDecompose(payload);
      }
      return { passed: true };
    },
    [mode]
  );

  const createDecomposeLive = useCallback(
    async (payload: DecomposePayload) => {
      if (mode === 'live' && liveClientRef.current) {
        await liveClientRef.current.createDecomposedTask(payload);
        await refreshData();
      }
    },
    [mode, refreshData]
  );

  const exportDualHelix = useCallback(
    async (format: DualHelixFormat) => {
      const extMap: Record<DualHelixFormat, { ext: string; mime: string }> = {
        json: { ext: 'json', mime: 'application/json;charset=utf-8' },
        markdown: { ext: 'md', mime: 'text/markdown;charset=utf-8' },
        csv: { ext: 'csv', mime: 'text/csv;charset=utf-8' },
      };
      let content: string | null = null;
      if (mode === 'live' && liveClientRef.current) {
        try {
          content = await liveClientRef.current.exportDualHelix(format);
        } catch {
          content = null;
        }
      }
      if (content === null) {
        content = synthesizeDualHelix(format, {
          artifacts: snapshot.artifacts?.artifacts ?? [],
          graveyard: snapshot.graveyard?.entries ?? [],
          leaderboard: snapshot.leaderboard ?? null,
        });
      }
      const { ext, mime } = extMap[format];
      triggerTextDownload(`openrsi-dual-helix.${ext}`, content, mime);
    },
    [mode, snapshot.artifacts, snapshot.graveyard, snapshot.leaderboard]
  );

  const pollGitHubActivity = useCallback(async () => {
    const res = await pollGitHubPublicActivity(config, patSession?.token ?? null);
    setGhIssues(res.issues);
    setGhRuns(res.runs);
    setRateLimit(res.rateLimit);
  }, [config, patSession]);

  const loadJoinText = useCallback(async () => {
    try {
      const txt =
        mode === 'live' && liveClientRef.current
          ? await liveClientRef.current.getJoinText()
          : await fetchStaticJoinText();
      setJoinText(txt);
      return txt;
    } catch {
      const fallback = await fetchStaticJoinText();
      setJoinText(fallback);
      return fallback;
    }
  }, [mode]);

  const getDeepLinks = useMemo(
    () => ({
      claim: (req: ClaimRequest) => buildClaimDeepLink(config, req),
      submission: (req: SubmitSolutionRequest) => buildSubmissionDeepLink(config, req),
      critique: (input: CritiqueInput) => buildCritiqueDeepLink(config, input),
      decompose: (payload: DecomposePayload) => buildDecomposeDeepLink(config, payload),
    }),
    [config]
  );

  const value: DataProviderContextValue = {
    config,
    mode,
    effectiveLiveApiUrl: effectiveLiveApiUrl || getLiveApiOverride(),
    forcedStatic,
    health,
    fallbackReason,
    loading,
    snapshot,
    sliceStatuses,
    critiques,
    joinText,
    user,
    patSession,
    authProviders,
    rateLimit,
    ghIssues,
    ghRuns,
    sseEvents,
    activeSubmissionId,
    liveClient: liveClientRef.current,
    refreshData,
    rebootstrap,
    saveClassicPat,
    logout,
    refreshLiveMe,
    claimTask,
    renewOrReleaseLease,
    submitSolution,
    submitCritique,
    validateDecomposeRemote,
    createDecomposeLive,
    exportDualHelix,
    pollGitHubActivity,
    loadJoinText,
    getDeepLinks,
  };

  return <DataProviderContext.Provider value={value}>{children}</DataProviderContext.Provider>;
};

export function useDataProvider(): DataProviderContextValue {
  const ctx = useContext(DataProviderContext);
  if (!ctx) {
    throw new Error('useDataProvider must be used within DataProviderProvider');
  }
  return ctx;
}
