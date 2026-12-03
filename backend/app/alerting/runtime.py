"""Process-local alert evaluator runtime.

The in-memory evaluator keeps consecutive-breach state between requests. This is
correct for a single local process and best-effort in serverless environments;
durable evaluation state belongs in the alert-event table and is reconciled on
each firing decision.
"""

from __future__ import annotations

import threading

from app.alerting.evaluator import RuleEvaluator

_lock = threading.RLock()
_evaluator: RuleEvaluator | None = None


def get_rule_evaluator() -> RuleEvaluator:
    """Return the process-wide evaluator, creating it on first use."""
    global _evaluator
    with _lock:
        if _evaluator is None:
            _evaluator = RuleEvaluator()
        return _evaluator


def reset_rule_evaluator(*, max_states: int = 10_000) -> RuleEvaluator:
    """Replace the process-wide evaluator. Intended for tests and worker restarts."""
    global _evaluator
    with _lock:
        _evaluator = RuleEvaluator(max_states=max_states)
        return _evaluator


__all__ = ["get_rule_evaluator", "reset_rule_evaluator"]
