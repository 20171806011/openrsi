#!/usr/bin/env bash
set -euo pipefail

export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8
export PYTHONHASHSEED=0
export PYTHONDONTWRITEBYTECODE=1
export OPENBLAS_NUM_THREADS=1
export OMP_NUM_THREADS=1
export MKL_NUM_THREADS=1
export VECLIB_MAXIMUM_THREADS=1
export NUMEXPR_NUM_THREADS=1

usage() {
  echo "Usage: openrsi-local-check.sh <task_id> <solution_file> [sandbox]" >&2
  echo "  sandbox: auto | docker | linux_unshare_seccomp | subprocess_watchdog (default: auto)" >&2
}

if [[ $# -lt 2 ]]; then
  echo "Error: missing required arguments <task_id> and <solution_file>." >&2
  usage
  exit 2
fi

TASK_ID="$1"
SOLUTION_FILE="$2"
SANDBOX="${3:-auto}"
if [[ "${SANDBOX}" == "--sandbox" ]]; then
  if [[ $# -lt 4 ]]; then
    echo "Error: --sandbox requires a tier value." >&2
    exit 2
  fi
  SANDBOX="$4"
fi

if [[ ! -f "$SOLUTION_FILE" ]]; then
  echo "Error: solution file not found: $SOLUTION_FILE" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VERIFIER_DIR="$REPO_ROOT/verifier"

norm_path() {
  local p="$1"
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$p"
  else
    printf '%s' "$p"
  fi
}

VERIFIER_PY_PATH="$(norm_path "$VERIFIER_DIR")"
SOLUTION_PY_PATH="$(norm_path "$SOLUTION_FILE")"

case "$(uname -s 2>/dev/null || echo "")" in
  MINGW*|MSYS*|CYGWIN*) PATH_SEP=";" ;;
  *) PATH_SEP=":" ;;
esac

if [[ -n "${PYTHONPATH:-}" ]]; then
  export PYTHONPATH="${VERIFIER_PY_PATH}${PATH_SEP}${PYTHONPATH}"
else
  export PYTHONPATH="${VERIFIER_PY_PATH}"
fi

find_python312() {
  local cand
  for cand in python3.12 python python3 "/c/qazwsx/python.exe"; do
    if command -v "$cand" >/dev/null 2>&1 || [[ -x "$cand" ]]; then
      if "$cand" -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 12) else 1)" >/dev/null 2>&1; then
        printf '%s' "$cand"
        return 0
      fi
    fi
  done
  if command -v py >/dev/null 2>&1; then
    if py -3.12 -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 12) else 1)" >/dev/null 2>&1; then
      printf '%s' "py -3.12"
      return 0
    fi
  fi
  return 1
}

PY_CMD="$(find_python312 || true)"
if [[ -z "$PY_CMD" ]]; then
  echo "Error: Python 3.12 executable not found." >&2
  exit 2
fi

run_py() {
  if [[ "$PY_CMD" == "py -3.12" ]]; then
    py -3.12 "$@"
  else
    "$PY_CMD" "$@"
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ENV_JSON_POSIX="$TMP_DIR/envelope.json"
VERDICT_JSON_POSIX="$TMP_DIR/verdict.json"
ENV_JSON="$(norm_path "$ENV_JSON_POSIX")"
VERDICT_JSON="$(norm_path "$VERDICT_JSON_POSIX")"

if ! run_py - "$TASK_ID" "$SOLUTION_PY_PATH" "$ENV_JSON" <<'PYEOF'
import json
import sys
from pathlib import Path

task_id, sol_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    from openrsi_verifier.models import SubmissionEnvelope
    from openrsi_verifier.tasks.registry import get_task_spec
except Exception as exc:
    print(f"Error: failed to import openrsi_verifier: {exc}", file=sys.stderr)
    raise SystemExit(2)

try:
    spec = get_task_spec(task_id)
except KeyError:
    print(f"Error: unknown task_id '{task_id}'", file=sys.stderr)
    raise SystemExit(2)

try:
    code = Path(sol_path).read_text(encoding="utf-8")
except Exception as exc:
    print(f"Error: cannot read solution file '{sol_path}': {exc}", file=sys.stderr)
    raise SystemExit(2)

if not code.strip():
    print(f"Error: solution file '{sol_path}' is empty", file=sys.stderr)
    raise SystemExit(2)

env = SubmissionEnvelope.from_code(
    submission_id=f"local-check-{task_id}",
    task_id=task_id,
    track=spec.track,
    code=code,
    contributor_id=0,
    contributor_login="local-dev",
    source_channel="local_cli",
)
Path(out_path).write_text(
    json.dumps(env.model_dump(mode="json"), indent=2, ensure_ascii=False),
    encoding="utf-8",
)
PYEOF
then
  exit 2
fi

set +e
run_py -m openrsi_verifier.cli verify --envelope "$ENV_JSON" --out "$VERDICT_JSON" --sandbox "$SANDBOX"
VERIFY_RC=$?
set -e

if [[ $VERIFY_RC -ne 0 ]] || [[ ! -f "$VERDICT_JSON_POSIX" ]]; then
  echo "Error: openrsi_verifier failed (exit=$VERIFY_RC)." >&2
  exit 2
fi

set +e
run_py - "$VERDICT_JSON" <<'PYEOF'
import json
import sys
from pathlib import Path

verdict = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
passed = bool(verdict.get("passed", False))
print(f"task_id: {verdict.get('task_id')}")
print(f"passed: {passed}")
print(f"failure_code: {verdict.get('failure_code')}")
print(f"primary_score: {verdict.get('primary_score')}")
print(f"sandbox_tier: {verdict.get('sandbox_tier')}")
print(f"seed_commitment: {verdict.get('seed_commitment')}")
if verdict.get("sanitized_diagnostics"):
    print(f"diagnostics: {verdict.get('sanitized_diagnostics')}")
raise SystemExit(0 if passed else 1)
PYEOF
FINAL_RC=$?
set -e

exit "$FINAL_RC"
