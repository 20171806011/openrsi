import type {
  AuthProviderInfo,
  AuthenticatedUser,
  ChallengeStartResponse,
  ClaimRequest,
  CritiqueInput,
  CritiqueRecord,
  DecomposePayload,
  DeviceFlowStartResponse,
  DualHelixFormat,
  SseTelemetryEvent,
  SubmitSolutionRequest,
  SubmitSolutionResponse,
} from '../types/api';
import type { ArtifactAddr, IsoDateTime, LeaseRecord, LedgerSnapshot, TaskRecord, VerificationResult } from '../types/schemas';

interface RawBackendCritique {
  critique_id: string;
  target_artifact_addr: ArtifactAddr;
  task_id?: string;
  claim_type?: CritiqueRecord['claim_type'];
  evidence_payload?: unknown;
  contributor_id?: number;
  contributor_login?: string;
  author_github_id?: number;
  author_login?: string;
  status?: CritiqueRecord['status'];
  created_at?: IsoDateTime;
  resolved_at?: IsoDateTime | null;
}

function normalizeCritique(raw: RawBackendCritique, fallback?: Partial<CritiqueRecord>): CritiqueRecord {
  const contributorId =
    typeof raw.contributor_id === 'number'
      ? raw.contributor_id
      : typeof raw.author_github_id === 'number'
        ? raw.author_github_id
        : (fallback?.contributor_id ?? 0);
  const contributorLogin =
    raw.contributor_login ?? raw.author_login ?? fallback?.contributor_login ?? 'unknown';
  return {
    critique_id: raw.critique_id,
    target_artifact_addr: raw.target_artifact_addr,
    task_id: raw.task_id ?? fallback?.task_id,
    claim_type: raw.claim_type ?? fallback?.claim_type ?? 'counterexample',
    evidence_payload:
      raw.evidence_payload !== undefined ? raw.evidence_payload : (fallback?.evidence_payload ?? ''),
    contributor_id: contributorId,
    contributor_login: contributorLogin,
    status: raw.status ?? fallback?.status ?? 'queued',
    created_at: raw.created_at ?? fallback?.created_at ?? new Date().toISOString(),
    resolved_at: raw.resolved_at ?? fallback?.resolved_at ?? null,
  };
}

export class LiveApiClient {
  private baseUrl: string;
  private csrfToken: string | null = null;
  private accessToken: string | null = null;

  constructor(baseUrl: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
  }

  private syncCsrfFromCookie(): string | null {
    try {
      const m = document.cookie.match(/(?:^|;\s*)(?:openrsi_csrf|csrf_token)=([^;]+)/);
      if (m && m[1]) {
        this.csrfToken = decodeURIComponent(m[1]);
      }
    } catch {
      // ignore
    }
    return this.csrfToken;
  }

  public setSessionTokens(opts: { csrfToken?: string | null; accessToken?: string | null }): void {
    if (opts.csrfToken !== undefined) this.csrfToken = opts.csrfToken;
    if (opts.accessToken !== undefined) this.accessToken = opts.accessToken;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const method = (init.method ?? 'GET').toUpperCase();
    const headers = new Headers(init.headers ?? {});
    if (!headers.has('Accept')) headers.set('Accept', 'application/json');
    if (init.body && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }

    if (method !== 'GET' && method !== 'HEAD') {
      const csrf = this.csrfToken ?? this.syncCsrfFromCookie();
      if (csrf) {
        headers.set('X-OpenRSI-CSRF', csrf);
      }
      if (this.accessToken) {
        headers.set('Authorization', `Bearer ${this.accessToken}`);
      }
    } else if (this.accessToken) {
      headers.set('Authorization', `Bearer ${this.accessToken}`);
    }

    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      method,
      headers,
      credentials: 'include',
    });

    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const errJson = (await res.json()) as {
          detail?: string;
          message?: string;
          error?: string;
          errors?: string[];
        };
        const joinedErrors =
          Array.isArray(errJson.errors) && errJson.errors.length > 0 ? errJson.errors.join(' ') : undefined;
        detail = errJson.detail ?? errJson.message ?? errJson.error ?? joinedErrors ?? detail;
      } catch {
        // ignore
      }
      throw new Error(detail);
    }

    const ct = res.headers.get('Content-Type') ?? '';
    if (ct.includes('application/json')) {
      return (await res.json()) as T;
    }
    return (await res.text()) as unknown as T;
  }

  async getSnapshot(): Promise<LedgerSnapshot> {
    return this.request<LedgerSnapshot>('/api/v1/snapshot');
  }

  async getJoinText(): Promise<string> {
    try {
      return await this.request<string>('/api/v1/join.txt', { headers: { Accept: 'text/plain' } });
    } catch {
      return await this.request<string>('/join.txt', { headers: { Accept: 'text/plain' } });
    }
  }

  async getAuthProviders(): Promise<AuthProviderInfo[]> {
    const raw = await this.request<Record<string, unknown>>('/api/v1/auth/providers');
    if (Array.isArray(raw.providers)) {
      return raw.providers as AuthProviderInfo[];
    }
    const tiers: Array<'A1' | 'A2' | 'A3' | 'A4'> = ['A1', 'A2', 'A3', 'A4'];
    const defaults: Record<'A1' | 'A2' | 'A3' | 'A4', string> = {
      A1: 'OAuth 2.0 + PKCE',
      A2: 'Device Flow Relay',
      A3: 'Token Exchange (Ephemeral)',
      A4: 'Zero-Token Ownership Challenge',
    };
    return tiers.map((tier) => {
      const entry = raw[tier] as Record<string, unknown> | undefined;
      return {
        tier,
        name: typeof entry?.name === 'string' ? entry.name : defaults[tier],
        configured: Boolean(entry?.configured),
      };
    });
  }

  async getMe(): Promise<AuthenticatedUser | null> {
    try {
      const me = await this.request<{
        github_id: number;
        github_login: string;
        auth_tier?: 'A1' | 'A2' | 'A3' | 'A4';
        csrf_token?: string;
      }>('/api/v1/auth/me');
      if (me.csrf_token) this.csrfToken = me.csrf_token;
      return {
        github_id: me.github_id,
        github_login: me.github_login,
        auth_tier: me.auth_tier ?? 'A1',
      };
    } catch {
      return null;
    }
  }

  getOAuthLoginUrl(redirectTo?: string): string {
    let target = redirectTo?.trim();
    if (!target && typeof window !== 'undefined' && /^https?:\/\//i.test(window.location.href)) {
      try {
        const apiOrigin = new URL(this.baseUrl, window.location.href).origin;
        if (apiOrigin === window.location.origin) {
          target = `${window.location.pathname}${window.location.search}${window.location.hash}` || '/';
        } else {
          target = window.location.href;
        }
      } catch {
        target = window.location.href;
      }
    }
    if (!target) {
      return `${this.baseUrl}/api/v1/auth/github/login`;
    }
    const params = new URLSearchParams({ redirect_to: target });
    return `${this.baseUrl}/api/v1/auth/github/login?${params.toString()}`;
  }

  async startDeviceFlow(): Promise<DeviceFlowStartResponse> {
    return this.request<DeviceFlowStartResponse>('/api/v1/auth/github/device/start', {
      method: 'POST',
      body: JSON.stringify({}),
    });
  }

  async pollDeviceFlow(deviceCode: string): Promise<{ status: string; user?: AuthenticatedUser }> {
    const res = await this.request<{
      status?: string;
      access_token?: string;
      jwt?: string;
      token?: string;
      csrf_token?: string;
      user?: AuthenticatedUser;
      github_id?: number;
      github_login?: string;
    }>('/api/v1/auth/github/device/poll', {
      method: 'POST',
      body: JSON.stringify({ device_code: deviceCode }),
    });
    const jwt = res.access_token ?? res.jwt ?? res.token ?? null;
    if (jwt || res.csrf_token) {
      this.setSessionTokens({ accessToken: jwt, csrfToken: res.csrf_token ?? this.csrfToken });
    }
    if (res.user) return { status: 'authorized', user: res.user };
    if (typeof res.github_id === 'number' && res.github_login) {
      return {
        status: 'authorized',
        user: { github_id: res.github_id, github_login: res.github_login, auth_tier: 'A2' },
      };
    }
    return { status: res.status ?? 'pending' };
  }

  async exchangeGitHubToken(githubToken: string): Promise<AuthenticatedUser> {
    const res = await this.request<{
      access_token?: string;
      jwt?: string;
      token?: string;
      csrf_token?: string;
      github_id?: number;
      github_login?: string;
      user?: { github_id: number; github_login: string };
    }>('/api/v1/auth/github/token-exchange', {
      method: 'POST',
      body: JSON.stringify({ github_token: githubToken }),
    });
    const jwt = res.access_token ?? res.jwt ?? res.token ?? null;
    this.setSessionTokens({ accessToken: jwt, csrfToken: res.csrf_token ?? this.csrfToken });
    const me = await this.getMe();
    if (me) return me;
    const gid = res.user?.github_id ?? res.github_id;
    const glogin = res.user?.github_login ?? res.github_login;
    if (typeof gid === 'number' && glogin) {
      return { github_id: gid, github_login: glogin, auth_tier: 'A3' };
    }
    throw new Error('Token exchange succeeded but user profile unavailable.');
  }

  async startOwnershipChallenge(githubLogin: string, channel: 'issue' | 'gist'): Promise<ChallengeStartResponse> {
    const res = await this.request<{
      challenge_id: string;
      nonce_token?: string;
      token?: string;
      instructions?: string;
    }>('/api/v1/auth/github/challenge/start', {
      method: 'POST',
      body: JSON.stringify({ github_login: githubLogin, channel }),
    });
    return {
      challenge_id: res.challenge_id,
      nonce_token: res.nonce_token ?? res.token ?? '',
      channel,
      instructions: res.instructions,
    };
  }

  async verifyOwnershipChallenge(
    challengeId: string,
    channel: 'issue' | 'gist',
    refValue: string
  ): Promise<AuthenticatedUser> {
    const body =
      channel === 'issue'
        ? { challenge_id: challengeId, issue_number: Number.parseInt(refValue, 10) }
        : { challenge_id: challengeId, gist_id: refValue.trim() };
    const res = await this.request<{
      access_token?: string;
      jwt?: string;
      token?: string;
      csrf_token?: string;
    }>('/api/v1/auth/github/challenge/verify', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    const jwt = res.access_token ?? res.jwt ?? res.token ?? null;
    this.setSessionTokens({ accessToken: jwt, csrfToken: res.csrf_token ?? this.csrfToken });
    const me = await this.getMe();
    if (!me) throw new Error('Challenge verified but failed to load session user.');
    return { ...me, auth_tier: 'A4' };
  }

  async logout(): Promise<void> {
    try {
      await this.request('/api/v1/auth/logout', { method: 'POST', body: JSON.stringify({}) });
    } finally {
      this.csrfToken = null;
      this.accessToken = null;
    }
  }

  async validateDecompose(payload: DecomposePayload): Promise<{ passed: boolean; errors?: string[] }> {
    return this.request<{ passed: boolean; ready?: boolean; errors?: string[] }>('/api/v1/tasks/decompose/validate', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async createDecomposedTask(payload: DecomposePayload): Promise<TaskRecord> {
    return this.request<TaskRecord>('/api/v1/tasks', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async claimTask(req: ClaimRequest): Promise<LeaseRecord> {
    const backendMode = req.mode === 'exclusive_lease' ? 'exclusive' : 'arena';
    return this.request<LeaseRecord>(`/api/v1/tasks/${encodeURIComponent(req.task_id)}/claim`, {
      method: 'POST',
      body: JSON.stringify({
        mode: backendMode,
        agent_name: req.agent_name || undefined,
      }),
    });
  }

  async renewLease(leaseId: string): Promise<LeaseRecord> {
    return this.request<LeaseRecord>(`/api/v1/leases/${encodeURIComponent(leaseId)}/renew`, {
      method: 'POST',
      body: JSON.stringify({}),
    });
  }

  async releaseLease(leaseId: string): Promise<LeaseRecord> {
    return this.request<LeaseRecord>(`/api/v1/leases/${encodeURIComponent(leaseId)}/release`, {
      method: 'POST',
      body: JSON.stringify({}),
    });
  }

  async submitSolution(req: SubmitSolutionRequest): Promise<SubmitSolutionResponse> {
    return this.request<SubmitSolutionResponse>('/api/v1/submissions', {
      method: 'POST',
      body: JSON.stringify({
        task_id: req.task_id,
        track: req.track,
        code: req.code,
        parent_artifact_addr: req.parent_artifact_addr || null,
        agent_name: req.agent_name || undefined,
      }),
    });
  }

  openSubmissionStream(
    submissionId: string,
    onEvent: (evt: SseTelemetryEvent) => void,
    onDone?: () => void
  ): () => void {
    const url = `${this.baseUrl}/api/v1/submissions/${encodeURIComponent(submissionId)}/stream`;
    const es = new EventSource(url, { withCredentials: true });
    let closed = false;

    const closeCleanly = () => {
      if (!closed) {
        closed = true;
        es.close();
        onDone?.();
      }
    };

    const parseData = (raw: string): Record<string, unknown> => {
      try {
        return JSON.parse(raw) as Record<string, unknown>;
      } catch {
        return { message: raw };
      }
    };

    es.addEventListener('status', (e) => {
      const d = parseData((e as MessageEvent<string>).data);
      onEvent({
        type: 'status',
        timestamp: String(d.timestamp ?? new Date().toISOString()),
        stage: typeof d.stage === 'string' ? d.stage : undefined,
        message: typeof d.message === 'string' ? d.message : String(d.status ?? 'status'),
        raw: d,
      });
    });

    es.addEventListener('log', (e) => {
      const d = parseData((e as MessageEvent<string>).data);
      onEvent({
        type: 'log',
        timestamp: String(d.timestamp ?? new Date().toISOString()),
        stage: typeof d.stage === 'string' ? d.stage : undefined,
        message: typeof d.line === 'string' ? d.line : typeof d.message === 'string' ? d.message : JSON.stringify(d),
        raw: d,
      });
    });

    es.addEventListener('verdict', (e) => {
      const d = parseData((e as MessageEvent<string>).data);
      const verdict = (d.verdict ?? d) as unknown as VerificationResult;
      onEvent({
        type: 'verdict',
        timestamp: verdict.verified_at ?? new Date().toISOString(),
        message: `${verdict.passed ? 'PASSED' : 'FAILED'} (${verdict.failure_code}) score=${verdict.primary_score}`,
        verdict,
        raw: d,
      });
      closeCleanly();
    });

    es.addEventListener('error', (e) => {
      if (e instanceof MessageEvent && typeof e.data === 'string' && e.data.length > 0) {
        const d = parseData(e.data);
        onEvent({
          type: 'error',
          timestamp: new Date().toISOString(),
          message:
            typeof d.detail === 'string'
              ? d.detail
              : typeof d.message === 'string'
                ? d.message
                : 'Verification error',
          raw: d,
        });
        closeCleanly();
      }
    });

    es.addEventListener('heartbeat', () => {
      onEvent({
        type: 'heartbeat',
        timestamp: new Date().toISOString(),
        message: 'heartbeat',
      });
    });

    return closeCleanly;
  }

  async getCritiques(): Promise<CritiqueRecord[]> {
    const res = await this.request<{ critiques?: RawBackendCritique[] }>('/api/v1/critiques');
    return Array.isArray(res.critiques) ? res.critiques.map((c) => normalizeCritique(c)) : [];
  }

  async submitCritique(
    input: CritiqueInput,
    actor?: { contributor_id?: number; contributor_login?: string }
  ): Promise<CritiqueRecord> {
    const raw = await this.request<RawBackendCritique>('/api/v1/critiques', {
      method: 'POST',
      body: JSON.stringify(input),
    });
    return normalizeCritique(raw, {
      claim_type: input.claim_type,
      evidence_payload: input.evidence_payload,
      contributor_id: actor?.contributor_id ?? 0,
      contributor_login: actor?.contributor_login ?? 'you',
      status: 'queued',
    });
  }

  async exportDualHelix(format: DualHelixFormat): Promise<string> {
    const res = await fetch(`${this.baseUrl}/api/v1/export/dual-helix?format=${encodeURIComponent(format)}`, {
      method: 'GET',
      credentials: 'include',
    });
    if (!res.ok) {
      throw new Error(`Export failed (HTTP ${res.status})`);
    }
    return await res.text();
  }
}
