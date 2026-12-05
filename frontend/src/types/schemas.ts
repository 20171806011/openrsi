// Canonical TypeScript definitions matching:
// - schemas/config.schema.json (openrsi.config.v1)
// - schemas/submission.v1.schema.json (openrsi.submission.v1)
// - schemas/verdict.v1.schema.json (openrsi.verdict.v1)
// - schemas/ledger.schema.json (9 data/*.json files + snapshot)

export type PlatformMode = 'github_native' | 'live';
export type BottleneckId = 'B1' | 'B2' | 'B3' | 'B4' | 'B5' | 'B6';
export type TrackType = 'track_b_python' | 'track_a_exact' | 'track_a_lean';
export type SourceChannel = 'github_issue' | 'github_pr' | 'live_api' | 'local_cli';
export type SandboxTier = 'docker' | 'linux_unshare_seccomp' | 'subprocess_watchdog';
export type ClaimMode = 'exclusive_lease' | 'arena';
export type TaskStatus = 'open' | 'leased' | 'arena' | 'solved' | 'proposed';
export type LeaseStatus = 'active' | 'released' | 'expired';
export type MetricDirection = 'min' | 'max';
export type DagEdgeRelation = 'blocks' | 'informs' | 'companion' | 'forks';

export type GraveyardFailureCode =
  | 'SYNTAX_OR_AST_BAN'
  | 'IMPORT_OR_AUDIT_VIOLATION'
  | 'TIMEOUT'
  | 'OOM'
  | 'BUDGET_EXCEEDED'
  | 'ACCURACY_BELOW_THRESHOLD'
  | 'EXACT_MISMATCH'
  | 'ANTI_CHEAT_FAIL'
  | 'LEAN_SPEC_MISMATCH'
  | 'LEAN_LEXICAL_BAN'
  | 'LEAN_AXIOM_VIOLATION'
  | 'SCHEMA_INVALID'
  | 'INTERNAL_ERROR';

export type FailureCode = 'NONE' | GraveyardFailureCode;

export type TaskId = string;
export type ArtifactAddr = string;
export type Sha256Hex = string;
export type IsoDateTime = string;

export interface PortalConfig {
  schema_version: 'openrsi.config.v1';
  repo_owner: string;
  repo_name: string;
  pages_url: string;
  live_api_url: string;
  health_timeout_ms: number;
  default_mode: PlatformMode;
  cors_enabled: boolean;
}

export interface SubmissionEnvelope {
  schema_version: 'openrsi.submission.v1';
  submission_id: string;
  task_id: TaskId;
  track: TrackType;
  contributor_id: number;
  contributor_login: string;
  source_channel: SourceChannel;
  issue_number: number | null;
  parent_artifact_addr: ArtifactAddr | null;
  code: string;
  code_sha256: Sha256Hex;
  submitted_at: IsoDateTime;
}

export interface VerificationResult {
  schema_version: 'openrsi.verdict.v1';
  submission_id: string;
  task_id: TaskId;
  track: TrackType;
  code_sha256: Sha256Hex;
  spec_sha256: Sha256Hex;
  passed: boolean;
  failure_code: FailureCode;
  primary_score: number;
  metrics: Record<string, number | boolean>;
  budget_report: Record<string, number>;
  sandbox_tier: SandboxTier;
  seed_commitment: Sha256Hex;
  sanitized_diagnostics: string;
  counterexample_sanitized: Record<string, unknown> | null;
  verified_at: IsoDateTime;
}

export interface StatusCounts {
  bottlenecks: number;
  tasks_total: number;
  tasks_open: number;
  active_leases: number;
  verified_artifacts: number;
  graveyard_entries: number;
  critiques: number;
}

export interface VerifierVersions {
  kernel: string;
  sandbox_image: string;
  lean_toolchain: string;
}

export interface StatusLedger {
  schema_version: 'openrsi.status.v1';
  updated_at: IsoDateTime;
  ledger_commit: string;
  platform_mode: PlatformMode;
  counts: StatusCounts;
  verifier_versions: VerifierVersions;
}

export interface BottleneckItem {
  id: BottleneckId;
  title: string;
  title_zh: string;
  description: string;
  description_zh: string;
  spearhead: boolean;
  target_metric: string;
  sota_summary: string;
  task_ids: TaskId[];
  progress_pct: number;
}

export interface BottlenecksLedger {
  schema_version: 'openrsi.bottlenecks.v1';
  updated_at: IsoDateTime;
  bottlenecks: BottleneckItem[];
}

export interface DagNode {
  id: string;
  task_id: TaskId | null;
  bottleneck_id: BottleneckId;
  label: string;
  label_zh: string;
  status: TaskStatus;
  track: TrackType;
  sota_score: number | null;
  artifact_addr: ArtifactAddr | null;
}

export interface DagEdge {
  source: string;
  target: string;
  relation: DagEdgeRelation;
}

export interface DagLedger {
  schema_version: 'openrsi.dag.v1';
  updated_at: IsoDateTime;
  nodes: DagNode[];
  edges: DagEdge[];
}

export interface TaskBudget {
  time_limit_s: number;
  memory_mb: number;
  max_bytes?: number | null;
  max_calls?: number | null;
  max_steps?: number | null;
  max_iters?: number | null;
  max_rank?: number | null;
  max_k?: number | null;
}

export interface TaskApiSignature {
  functions: string[];
  entrypoint_module: string;
}

export interface TaskMetricsSpec {
  primary_metric: string;
  direction: MetricDirection;
  pass_threshold: number;
  sota_value: number | null;
}

export interface TaskRecord {
  task_id: TaskId;
  bottleneck_id: BottleneckId;
  title: string;
  title_zh: string;
  description: string;
  description_zh: string;
  track: TrackType;
  claim_mode: ClaimMode;
  arena_fallback: boolean;
  status: TaskStatus;
  active_lease_id: string | null;
  active_claimant_login: string | null;
  active_claimant_id: number | null;
  crowding_score: number;
  budget: TaskBudget;
  api_signature: TaskApiSignature;
  metrics: TaskMetricsSpec;
  spec_sha256: Sha256Hex;
  companion_task_id: TaskId | null;
  parent_artifact_addr: ArtifactAddr | null;
}

export interface TasksLedger {
  schema_version: 'openrsi.tasks.v1';
  updated_at: IsoDateTime;
  tasks: TaskRecord[];
}

export interface LeaseRecord {
  lease_id: string;
  task_id: TaskId;
  claimant_id: number;
  claimant_login: string;
  mode: ClaimMode;
  agent_name: string | null;
  issue_number: number | null;
  status: LeaseStatus;
  claimed_at: IsoDateTime;
  expires_at: IsoDateTime;
  renewals: number;
  last_renewed_at: IsoDateTime | null;
}

export interface LeasesLedger {
  schema_version: 'openrsi.leases.v1';
  updated_at: IsoDateTime;
  default_ttl_hours: number;
  max_renewals: number;
  leases: LeaseRecord[];
}

export interface ResourceFootprint {
  bytes?: number;
  calls?: number;
  steps?: number;
  runtime_ms: number;
}

export interface LeaderboardEntry {
  task_id: TaskId;
  artifact_addr: ArtifactAddr;
  submission_id: string;
  contributor_id: number;
  contributor_login: string;
  track: TrackType;
  primary_score: number;
  secondary_metrics: Record<string, number | boolean>;
  resource_footprint: ResourceFootprint;
  is_sota: boolean;
  is_pareto: boolean;
  verified_at: IsoDateTime;
}

export interface LeaderboardLedger {
  schema_version: 'openrsi.leaderboard.v1';
  updated_at: IsoDateTime;
  entries: LeaderboardEntry[];
  pareto_frontiers: Record<string, ArtifactAddr[]>;
}

export interface ArtifactRecord {
  artifact_addr: ArtifactAddr;
  task_id: TaskId;
  submission_id: string;
  contributor_id: number;
  contributor_login: string;
  parent_addr: ArtifactAddr | null;
  parent_artifact_addr?: ArtifactAddr | null;
  code_sha256: Sha256Hex;
  spec_sha256: Sha256Hex;
  verdict_sha256: Sha256Hex;
  primary_score: number;
  metrics: Record<string, number | boolean>;
  registry_path: string;
  created_at: IsoDateTime;
  falsified: boolean;
  critique_ids: string[];
}

export interface ArtifactsLedger {
  schema_version: 'openrsi.artifacts.v1';
  updated_at: IsoDateTime;
  artifacts: ArtifactRecord[];
}

export interface GraveyardEntry {
  graveyard_id: string;
  task_id: TaskId;
  submission_id: string;
  contributor_id: number;
  contributor_login: string;
  failure_code: GraveyardFailureCode;
  summary_sanitized: string;
  counterexample_sanitized: Record<string, unknown> | null;
  created_at: IsoDateTime;
}

export interface GraveyardLedger {
  schema_version: 'openrsi.graveyard.v1';
  updated_at: IsoDateTime;
  entries: GraveyardEntry[];
}

export interface RecentSubmission {
  submission_id: string;
  task_id: TaskId;
  contributor_id: number;
  contributor_login: string;
  track: TrackType;
  source_channel: SourceChannel;
  passed: boolean;
  failure_code: FailureCode;
  primary_score: number;
  artifact_addr: ArtifactAddr | null;
  sandbox_tier: SandboxTier;
  verified_at: IsoDateTime;
}

export interface SubmissionsRecentLedger {
  schema_version: 'openrsi.submissions_recent.v1';
  updated_at: IsoDateTime;
  submissions: RecentSubmission[];
}

export interface LedgerSnapshot {
  status: StatusLedger;
  bottlenecks: BottlenecksLedger;
  dag: DagLedger;
  tasks: TasksLedger;
  leases: LeasesLedger;
  leaderboard: LeaderboardLedger;
  artifacts: ArtifactsLedger;
  graveyard: GraveyardLedger;
  submissions_recent: SubmissionsRecentLedger;
}
