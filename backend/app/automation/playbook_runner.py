"""Deterministic, side-effect-free playbook step executor.

:class:`PlaybookRunner` validates a playbook's step DAG and produces a
step-by-step execution trace. It performs **no** real device mutation, SSH,
HTTP, or SNMP calls — every step is simulated — which keeps it safe for
serverless request handlers, dry runs, and tests. Real remediation actions are
expected to be performed by out-of-band workers that consume the emitted
``playbook.execution.*`` domain events.

A step is a mapping with the following keys (only ``step_id`` is required):

- ``step_id`` (str): unique identifier, ``[a-zA-Z0-9_-]+``.
- ``name`` (str): human label (defaults to ``step_id``).
- ``step_type`` (str): e.g. ``ssh_command``, ``http_request``, ``notify``.
- ``depends_on`` (list[str]): ids of steps that must complete first.
- ``config`` (dict): free-form step configuration.
- ``timeout_seconds`` (int): per-step budget (advisory in simulation).
- ``retry_count`` (int): retries to attempt on failure (advisory).
- ``on_failure`` (str): ``abort`` | ``continue`` | ``rollback``.
- ``requires_approval`` (bool): marks the step as needing human sign-off.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from app.core.exceptions import ValidationError
from app.db.base import utcnow

_STEP_ID_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
_VALID_ON_FAILURE = frozenset({"abort", "continue", "rollback"})


def _as_mapping(step: Any) -> dict[str, Any]:
    if isinstance(step, Mapping):
        return dict(step)
    if hasattr(step, "model_dump"):
        return dict(step.model_dump())
    raise ValidationError("Playbook step must be a mapping or Pydantic model")


def _step_id(step: Mapping[str, Any]) -> str:
    raw = step.get("step_id") or step.get("id") or step.get("step")
    if not raw:
        raise ValidationError("Playbook step is missing a 'step_id'")
    return str(raw)


def _step_name(step: Mapping[str, Any]) -> str:
    return str(step.get("name") or step.get("step") or _step_id(step))


def _step_type(step: Mapping[str, Any]) -> str:
    return str(step.get("step_type") or step.get("type") or "ssh_command")


def _on_failure(step: Mapping[str, Any]) -> str:
    raw = str(step.get("on_failure") or "abort").lower()
    return raw if raw in _VALID_ON_FAILURE else "abort"


class PlaybookRunner:
    """Validates playbook step graphs and simulates their execution."""

    def validate_steps(self, steps: Sequence[Any]) -> list[dict[str, Any]]:
        """Validate uniqueness, dependencies, and acyclicity of ``steps``.

        Returns the normalised step mappings. Raises :class:`ValidationError`
        on the first structural problem encountered.
        """
        normalised: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw in steps:
            step = _as_mapping(raw)
            sid = _step_id(step)
            if not _STEP_ID_RE.match(sid):
                raise ValidationError(
                    f"Invalid step_id '{sid}'; allowed characters are letters, digits, '_' and '-'."
                )
            if sid in seen:
                raise ValidationError(f"Duplicate playbook step_id '{sid}'.")
            seen.add(sid)
            normalised.append(step)

        id_set = set(seen)
        adjacency: dict[str, list[str]] = {}
        for step in normalised:
            sid = _step_id(step)
            deps = step.get("depends_on") or []
            if not isinstance(deps, (list, tuple)):
                raise ValidationError(f"'depends_on' for step '{sid}' must be a list.")
            dep_list: list[str] = []
            for dep in deps:
                dep_id = str(dep)
                if dep_id not in id_set:
                    raise ValidationError(
                        f"Step '{sid}' depends on unknown step_id '{dep_id}'."
                    )
                if dep_id == sid:
                    raise ValidationError(f"Step '{sid}' cannot depend on itself.")
                dep_list.append(dep_id)
            adjacency[sid] = dep_list

        self._assert_acyclic(adjacency)
        return normalised

    @staticmethod
    def _assert_acyclic(adjacency: Mapping[str, Sequence[str]]) -> None:
        state: dict[str, int] = {}

        def _visit(node: str) -> bool:
            state[node] = 1
            for nxt in adjacency.get(node, ()):
                nxt_state = state.get(nxt, 0)
                if nxt_state == 1 or (nxt_state == 0 and _visit(nxt)):
                    return True
            state[node] = 2
            return False

        for node in adjacency:
            if state.get(node, 0) == 0 and _visit(node):
                raise ValidationError("Playbook step dependencies contain a cycle.")

    def topological_order(self, steps: Sequence[Any]) -> list[dict[str, Any]]:
        """Return ``steps`` ordered so every dependency precedes its dependents."""
        normalised = self.validate_steps(steps)
        by_id = {_step_id(s): s for s in normalised}
        ordered: list[dict[str, Any]] = []
        visited: set[str] = set()

        def _emit(sid: str) -> None:
            if sid in visited:
                return
            visited.add(sid)
            for dep in by_id[sid].get("depends_on") or []:
                _emit(str(dep))
            ordered.append(by_id[sid])

        for step in normalised:
            _emit(_step_id(step))
        return ordered

    def run(
        self,
        *,
        steps: Sequence[Any],
        parameters: Mapping[str, Any] | None = None,
        target_devices: Sequence[str] | None = None,
        dry_run: bool = False,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Simulate execution of ``steps`` and return a structured trace."""
        ordered = self.topological_order(steps)
        params = dict(parameters or {})
        devices = [str(d) for d in (target_devices or [])]
        step_runs: list[dict[str, Any]] = []
        failed = False
        error_message: str | None = None

        for step in ordered:
            sid = _step_id(step)
            name = _step_name(step)
            stype = _step_type(step)
            device_id = devices[0] if devices else params.get("device_id")
            started = utcnow()
            status = "succeeded"
            output: dict[str, Any] = {
                "dry_run": dry_run,
                "simulated": True,
                "step_type": stype,
                "config": dict(step.get("config") or {}),
                "reason": reason,
            }
            error: str | None = None

            if failed:
                status = "skipped"
                error = "Skipped because a previous step failed."
            elif dry_run:
                output["would_execute"] = True
            else:
                output["executed"] = True

            step_runs.append(
                {
                    "step": sid,
                    "step_id": sid,
                    "name": name,
                    "step_type": stype,
                    "device_id": device_id,
                    "status": status,
                    "started_at": started.isoformat(),
                    "timestamp": utcnow().isoformat(),
                    "duration_ms": 0.0,
                    "output": output,
                    "error": error,
                }
            )

        statuses = {r["status"] for r in step_runs}
        if "failed" in statuses:
            overall = "failed"
            error_message = "One or more playbook steps failed."
        elif "skipped" in statuses:
            overall = "failed"
            error_message = error_message or "Playbook aborted before completion."
        else:
            overall = "succeeded"

        return {
            "status": overall,
            "step_runs": step_runs,
            "error_message": error_message,
            "dry_run": dry_run,
        }


__all__ = ["PlaybookRunner"]