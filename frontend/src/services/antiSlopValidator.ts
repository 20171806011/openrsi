import { isValidTaskSlug, stripUntrustedDelimiters } from '../security/sanitize';
import type { AntiSlopStepResult, AntiSlopValidationResult, DecomposePayload } from '../types/api';

const GATE_PLACEHOLDER_RE = /\[(?:STRIPPED_MARKER|DELIM_STRIPPED|DELIM_PREFIX_STRIPPED|REDACTED_PATH|HOST_PATH)\]_?/gi;
const ACTIVE_INJECTION_RE =
  /<\s*\/?\s*(?:script|iframe|svg|img|object|embed|style|link|meta|base|form)\b|\bon\w+\s*=|(?:javascript|vbscript)\s*:|data\s*:\s*(?:text\/html|text\/javascript|application\/xhtml\+xml)/i;

function sanitizeGateField(raw: string | null | undefined): string {
  return stripUntrustedDelimiters(raw ?? '')
    .replace(GATE_PLACEHOLDER_RE, '')
    .replace(/\s+/g, ' ')
    .trim();
}

const METRIC_SIGNAL_RE =
  /\d|<=|>=|==|<|>|%|norm|exact|r\^2|pearson|cosine|mse|mae|accuracy|recall|rank|variance|gap|kl|bpc/i;
const VAGUE_SLOP_RE =
  /\b(tbd|todo|lorem ipsum|placeholder|n\/a|to be determined|smarter|better overall|improve quality|more intelligent|good performance|better model|higher quality|general improvement|be better)\b/i;
const BUDGET_UNIT_RE = /\d/;
const UNBOUNDED_RE = /\b(unlimited|infinite|unbounded|no limit|without limit|any amount|any memory|any time|no budget)\b/i;
const ORACLE_SIGNAL_RE =
  /oracle|split-proc|split proc|hmac|seed|lean|exact|determinis|verifier|counterexample|test|assert|fraction|farkas|sandbox/i;
const SLOP_ORACLE_RE =
  /\b(llm judge|llm-as-a-judge|gpt-4|human review|manual grading|subjective|vibes|self-reported)\b/i;
const BASELINE_SIGNAL_RE = /\d|baseline|random|uniform|naive|below|exceed|gap|sota|fail|zero|trivial/i;
const PLACEHOLDER_SLOP_RE = /\b(tbd|todo|lorem ipsum|placeholder|n\/a)\b/i;

export function validateAntiSlopDecompose(payload: DecomposePayload): AntiSlopValidationResult {
  const errors: string[] = [];
  const slug = (payload.proposed_task_id ?? '').trim();
  const rawTitle = payload.proposed_title ?? '';
  const rawS1 = payload.step1_exact_metric ?? '';
  const rawS2 = payload.step2_bounded_budget ?? '';
  const rawS3 = payload.step3_falsifiable_oracle ?? '';
  const rawS4 = payload.step4_nontrivial_baseline ?? '';

  const title = sanitizeGateField(rawTitle);
  const s1 = sanitizeGateField(rawS1);
  const s2 = sanitizeGateField(rawS2);
  const s3 = sanitizeGateField(rawS3);
  const s4 = sanitizeGateField(rawS4);

  const slugValid = isValidTaskSlug(slug);
  if (!slugValid) {
    errors.push('proposed_task_id must match ^[a-z0-9-]{3,64}$.');
  }
  const titleHasInjection = ACTIVE_INJECTION_RE.test(rawTitle) || ACTIVE_INJECTION_RE.test(title);
  const titleValid = title.length >= 5 && !titleHasInjection;
  if (!titleValid) {
    errors.push('proposed_title must be at least 5 clean characters without HTML/delimiter injection.');
  }

  const hasMetricSignal = METRIC_SIGNAL_RE.test(s1);
  const isVagueSlop = VAGUE_SLOP_RE.test(s1);
  const step1Passed =
    s1.length >= 12 &&
    hasMetricSignal &&
    !isVagueSlop &&
    !ACTIVE_INJECTION_RE.test(rawS1) &&
    !ACTIVE_INJECTION_RE.test(s1);
  const step1: AntiSlopStepResult = {
    step: 1,
    passed: step1Passed,
    reason: step1Passed
      ? undefined
      : 'Step 1 requires >= 12 characters with a concrete quantitative metric and pass threshold (no vague terms like "smarter", "better overall", or "TBD").',
  };
  if (!step1Passed && step1.reason) errors.push(step1.reason);

  const step2Passed =
    s2.length >= 10 &&
    BUDGET_UNIT_RE.test(s2) &&
    !UNBOUNDED_RE.test(s2) &&
    !ACTIVE_INJECTION_RE.test(rawS2) &&
    !ACTIVE_INJECTION_RE.test(s2);
  const step2: AntiSlopStepResult = {
    step: 2,
    passed: step2Passed,
    reason: step2Passed
      ? undefined
      : 'Step 2 requires >= 10 characters with finite numeric resource bounds (RAM/time/bytes/oracle calls); "unlimited" or "unbounded" is rejected.',
  };
  if (!step2Passed && step2.reason) errors.push(step2.reason);

  const step3Passed =
    s3.length >= 15 &&
    ORACLE_SIGNAL_RE.test(s3) &&
    !SLOP_ORACLE_RE.test(s3) &&
    !ACTIVE_INJECTION_RE.test(rawS3) &&
    !ACTIVE_INJECTION_RE.test(s3);
  const step3: AntiSlopStepResult = {
    step: 3,
    passed: step3Passed,
    reason: step3Passed
      ? undefined
      : 'Step 3 requires >= 15 characters specifying a deterministic, formal, or split-process falsifiable verification oracle.',
  };
  if (!step3Passed && step3.reason) errors.push(step3.reason);

  const step4Passed =
    s4.length >= 15 &&
    BASELINE_SIGNAL_RE.test(s4) &&
    !PLACEHOLDER_SLOP_RE.test(s4) &&
    !ACTIVE_INJECTION_RE.test(rawS4) &&
    !ACTIVE_INJECTION_RE.test(s4);
  const step4: AntiSlopStepResult = {
    step: 4,
    passed: step4Passed,
    reason: step4Passed
      ? undefined
      : 'Step 4 requires a concrete non-triviality baseline showing trivial/random approaches fail the threshold.',
  };
  if (!step4Passed && step4.reason) errors.push(step4.reason);

  const steps = [step1, step2, step3, step4];
  const passed = slugValid && titleValid && steps.every((s) => s.passed);

  return {
    passed,
    slugValid,
    titleValid,
    steps,
    errors,
  };
}
