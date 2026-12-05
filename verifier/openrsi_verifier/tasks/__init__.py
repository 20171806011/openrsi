"""OpenRSI Day-1 task evaluators and registry."""

from openrsi_verifier.tasks.base import TaskEvaluator
from openrsi_verifier.tasks.registry import (
    TASK_EVALUATORS,
    get_evaluator,
    get_task_spec,
    list_task_specs,
)

__all__ = [
    "TASK_EVALUATORS",
    "TaskEvaluator",
    "get_evaluator",
    "get_task_spec",
    "list_task_specs",
]
