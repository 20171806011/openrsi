"""Registry mapping all 10 OpenRSI Day-1 task IDs to their TaskEvaluator instances."""

from __future__ import annotations

from openrsi_verifier.models import TaskSpec
from openrsi_verifier.tasks.b1_kv_quant_2bit import B1KvQuant2BitEvaluator
from openrsi_verifier.tasks.b1_o1_assoc_recall import B1O1AssocRecallEvaluator
from openrsi_verifier.tasks.b1_sparse_routing import B1SparseRoutingEvaluator
from openrsi_verifier.tasks.b1_theory_error_bound import B1TheoryErrorBoundEvaluator
from openrsi_verifier.tasks.b1_theory_error_bound_lean import B1TheoryErrorBoundLeanEvaluator
from openrsi_verifier.tasks.b2_continual_update import B2ContinualUpdateEvaluator
from openrsi_verifier.tasks.b3_deep_reasoning_loop import B3DeepReasoningLoopEvaluator
from openrsi_verifier.tasks.b4_sample_efficient_opt import B4SampleEfficientOptEvaluator
from openrsi_verifier.tasks.b5_length_extrapolation import B5LengthExtrapolationEvaluator
from openrsi_verifier.tasks.b6_low_rank_tensor import B6LowRankTensorEvaluator
from openrsi_verifier.tasks.base import TaskEvaluator

_EVALUATOR_CLASSES: tuple[type[TaskEvaluator], ...] = (
    B1KvQuant2BitEvaluator,
    B1O1AssocRecallEvaluator,
    B1SparseRoutingEvaluator,
    B1TheoryErrorBoundEvaluator,
    B1TheoryErrorBoundLeanEvaluator,
    B2ContinualUpdateEvaluator,
    B3DeepReasoningLoopEvaluator,
    B4SampleEfficientOptEvaluator,
    B5LengthExtrapolationEvaluator,
    B6LowRankTensorEvaluator,
)

TASK_EVALUATORS: dict[str, TaskEvaluator] = {
    cls.spec.task_id: cls() for cls in _EVALUATOR_CLASSES
}


def get_evaluator(task_id: str) -> TaskEvaluator:
    if task_id not in TASK_EVALUATORS:
        raise KeyError(f"Unknown OpenRSI task_id: {task_id!r}")
    return TASK_EVALUATORS[task_id]


def get_task_spec(task_id: str) -> TaskSpec:
    return get_evaluator(task_id).spec


def list_task_specs() -> list[TaskSpec]:
    return [evaluator.spec for evaluator in TASK_EVALUATORS.values()]
