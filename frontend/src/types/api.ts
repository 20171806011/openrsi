import type {
  ArtifactAddr,
  BottleneckId,
  ClaimMode,
  IsoDateTime,
  LedgerSnapshot,
  PlatformMode,
  PortalConfig,
  TaskRecord,
  TrackType,
  VerificationResult,
} from './schemas';

export interface HealthStatus {
  status: 'ok' | string;
  mode: 'live' | string;
  version: string;
  sandbox_tier: string;
  auth_tiers: Record<string, boolean> | string[];
  ledger_hash: string;
  timestamp: IsoDateTime;
}

export interface AuthProviderInfo {
  tier: 'A1' | 'A2' | 'A3' | 'A4';
  name: string;
  configured: boolean;
  description?: string;
}

export interface AuthenticatedUser {
  github_id: number;
  github_login: string;
  auth_tier: 'A1' | 'A2' | 'A3' | 'A4' | 'pat';
  scopes?: string[];
}

export interface DeviceFlowStartResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  expires_in: number;
  interval: number;
}

export interface ChallengeStartResponse {
  challenge_id: string;
  nonce_token: string;
  channel: 'issue' | 'gist';
  instructions?: string;
}

export type CritiqueClaimType =
  | 'counterexample'
  | 'budget_violation'
  | 'non_determinism'
  | 'proof_gap';

export type CritiqueStatus =
  | 'open'
  | 'queued'
  | 'recorded'
  | 'verified_falsified'
  | 'confirmed'
  | 'rejected';

export interface CritiqueRecord {
  critique_id: string;
  target_artifact_addr: ArtifactAddr;
  task_id?: string;
  claim_type: CritiqueClaimType | 'anti_cheat' | 'reproducibility';
  evidence_payload: unknown;
  contributor_id: number;
  contributor_login: string;
  status: CritiqueStatus;
  created_at: IsoDateTime;
  resolved_at?: IsoDateTime | null;
}

export interface CritiqueInput {
  target_artifact_addr: ArtifactAddr;
  claim_type: CritiqueClaimType;
  evidence_payload: string;
}

export interface DecomposePayload {
  parent_task_or_bottleneck: string;
  proposed_task_id: string;
  proposed_title: string;
  proposed_title_zh?: string;
  track?: TrackType;
  step1_exact_metric: string;
  step2_bounded_budget: string;
  step3_falsifiable_oracle: string;
  step4_nontrivial_baseline: string;
}

export interface AntiSlopStepResult {
  step: 1 | 2 | 3 | 4;
  passed: boolean;
  reason?: string;
}

export interface AntiSlopValidationResult {
  passed: boolean;
  slugValid: boolean;
  titleValid: boolean;
  steps: AntiSlopStepResult[];
  errors: string[];
}

export interface GitHubRateLimit {
  limit: number | null;
  remaining: number | null;
  resetAt: IsoDateTime | null;
  exhausted: boolean;
}

export interface GitHubIssueSummary {
  number: number;
  title: string;
  state: string;
  html_url: string;
  user_login: string;
  created_at: IsoDateTime;
  labels: string[];
}

export interface GitHubWorkflowRunSummary {
  id: number;
  name: string;
  status: string;
  conclusion: string | null;
  html_url: string;
  created_at: IsoDateTime;
}

export type LedgerSliceKey = keyof LedgerSnapshot;

export interface SliceLoadStatus {
  key: LedgerSliceKey;
  ok: boolean;
  error: string | null;
  loadedAt: IsoDateTime | null;
}

export type DualHelixFormat = 'json' | 'markdown' | 'csv';

export interface SseTelemetryEvent {
  type: 'status' | 'log' | 'verdict' | 'error' | 'heartbeat';
  timestamp: string;
  message?: string;
  stage?: string;
  verdict?: VerificationResult;
  raw?: unknown;
}

export interface ClaimRequest {
  task_id: string;
  mode: ClaimMode;
  agent_name?: string;
  approach_summary?: string;
  ttl_seconds?: number;
}

export interface SubmitSolutionRequest {
  task_id: string;
  track: TrackType;
  code: string;
  parent_artifact_addr?: ArtifactAddr | null;
  agent_name?: string;
  notes?: string;
}

export interface SubmitSolutionResponse {
  submission_id: string;
  stream_url?: string;
  status: string;
  issue_url?: string;
}

export interface ContributorProfileData {
  github_id: number;
  github_login: string | null;
  artifacts_count: number;
  sota_count: number;
  active_leases_count: number;
  recent_submissions_count: number;
  graveyard_count: number;
}

export interface BootstrapResult {
  config: PortalConfig;
  effectiveLiveApiUrl: string;
  mode: PlatformMode;
  health: HealthStatus | null;
  fallbackReason: string | null;
  forcedStatic: boolean;
}

export type { TaskRecord, BottleneckId };
