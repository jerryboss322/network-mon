"""Declarative, regex-driven compliance evaluation engine.

:class:`ComplianceEngine` turns a :class:`~app.models.automation.CompliancePolicy`
(its ``rules_json`` list) plus a device configuration string into a scored,
per-rule finding set. It performs **no** I/O and never mutates devices, which
keeps it safe to run inside serverless request handlers and background jobs.

Each rule is a plain mapping with the following recognised keys (all optional
except ``rule_id``/``pattern`` depending on ``rule_type``):

- ``rule_id`` (str): stable identifier referenced in findings and events.
- ``title`` (str): human readable summary.
- ``rule_type`` (str): one of ``regex_required``, ``regex_forbidden``,
  ``block_contains``, ``exact_line``, ``min_line_count``, ``json_path``.
- ``pattern`` (str): the regex / literal / threshold the rule evaluates.
- ``block_selector`` (str | None): optional parent-section regex; when set the
  rule only applies inside the first matching block.
- ``severity`` (str): ``info``/``low``/``warning``/``high``/``critical``.
- ``control_ref`` (str | None): benchmark reference (e.g. ``CIS-IOS-2.1.3``).
- ``remediation_hint`` (str | None): suggested fix shown in the UI.
- ``weight`` (float): relative scoring weight (defaults to ``1.0``).

The engine returns a dictionary shaped for
:meth:`app.automation.automation_service.AutomationService.evaluate_compliance`
and the ``ComplianceEvaluation`` ORM record.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

_DEFAULT_WEIGHT = 1.0
_DEFAULT_SEVERITY = "high"
_VALID_SEVERITIES = frozenset({"info", "low", "warning", "high", "critical"})
_RULE_TYPES = frozenset(
    {
        "regex_required",
        "regex_forbidden",
        "block_contains",
        "exact_line",
        "min_line_count",
        "json_path",
    }
)


def _as_mapping(rule: Any) -> dict[str, Any]:
    if isinstance(rule, Mapping):
        return dict(rule)
    if hasattr(rule, "model_dump"):
        return dict(rule.model_dump())
    return {"rule_id": str(rule), "pattern": str(rule)}


def _severity_of(rule: Mapping[str, Any]) -> str:
    raw = str(rule.get("severity", _DEFAULT_SEVERITY)).lower()
    return raw if raw in _VALID_SEVERITIES else _DEFAULT_SEVERITY


def _weight_of(rule: Mapping[str, Any]) -> float:
    try:
        weight = float(rule.get("weight", _DEFAULT_WEIGHT))
    except (TypeError, ValueError):
        return _DEFAULT_WEIGHT
    return weight if weight > 0 else _DEFAULT_WEIGHT


def _matching_lines(pattern: str, text: str) -> list[str]:
    try:
        regex = re.compile(pattern, re.MULTILINE)
    except re.error:
        return []
    hits: list[str] = []
    for line in text.splitlines():
        if regex.search(line):
            hits.append(line.rstrip())
    return hits


def _select_block(selector: str, text: str) -> str | None:
    """Return the first block whose header matches ``selector``.

    A block runs from the matching header line up to (but excluding) the next
    line that looks like a new top-level section header (a non-indented line).
    Returns ``None`` when the selector is not present.
    """
    try:
        header_re = re.compile(selector, re.MULTILINE)
    except re.error:
        return None
    lines = text.splitlines()
    start: int | None = None
    for idx, line in enumerate(lines):
        if header_re.search(line):
            start = idx
            break
    if start is None:
        return None
    block = [lines[start]]
    for line in lines[start + 1 :]:
        if line and not line[0].isspace() and not line.lstrip().startswith(("!", "#")):
            break
        block.append(line)
    return "\n".join(block)


def _resolve_json_path(path: str, payload: Any) -> tuple[bool, Any]:
    """Resolve a dotted/bracketed JSON path. Returns ``(found, value)``."""
    if not path:
        return False, None
    current: Any = payload
    for token in re.findall(r"[^.\[\]]+", path):
        if isinstance(current, Mapping):
            if token not in current:
                return False, None
            current = current[token]
        elif isinstance(current, Sequence) and not isinstance(current, (str, bytes)):
            try:
                current = current[int(token)]
            except (ValueError, IndexError):
                return False, None
        else:
            return False, None
    return True, current


class ComplianceEngine:
    """Stateless evaluator for declarative configuration compliance rules."""

    def evaluate(self, policy: Any, content: str) -> dict[str, Any]:
        """Evaluate ``policy`` against ``content`` and return a scored result."""
        text = content or ""
        rules = list(getattr(policy, "rules_json", None) or [])
        findings: list[dict[str, Any]] = []
        passed_weight = 0.0
        failed_weight = 0.0
        passed_count = 0
        failed_count = 0

        for raw_rule in rules:
            rule = _as_mapping(raw_rule)
            finding = self._evaluate_rule(rule, text)
            findings.append(finding)
            weight = _weight_of(rule)
            if finding["passed"]:
                passed_count += 1
                passed_weight += weight
            else:
                failed_count += 1
                failed_weight += weight

        total_weight = passed_weight + failed_weight
        score_pct = round((passed_weight / total_weight) * 100.0, 2) if total_weight else 100.0
        if failed_count == 0:
            status = "compliant"
        elif passed_count == 0:
            status = "non_compliant"
        else:
            status = "partial"

        return {
            "status": status,
            "score_pct": score_pct,
            "passed_count": passed_count,
            "failed_count": failed_count,
            "findings": findings,
        }

    def _evaluate_rule(self, rule: Mapping[str, Any], text: str) -> dict[str, Any]:
        rule_id = str(rule.get("rule_id") or rule.get("id") or "rule")
        title = str(rule.get("title") or rule_id)
        rule_type = str(rule.get("rule_type") or "").lower()
        if not rule_type and "must_match" in rule:
            rule_type = "regex_required" if rule.get("must_match") else "regex_forbidden"
        if not rule_type:
            rule_type = "regex_required"
        pattern = str(rule.get("pattern") or "")
        selector = rule.get("block_selector")
        severity = _severity_of(rule)
        control_ref = rule.get("control_ref")
        remediation_hint = rule.get("remediation_hint")

        scope = text
        block_missing = False
        if selector:
            block = _select_block(str(selector), text)
            if block is None:
                block_missing = True
                scope = ""
            else:
                scope = block

        passed, matched, message = self._apply_rule(rule_type, pattern, scope, text)

        if block_missing and rule_type in {"regex_required", "block_contains"}:
            passed = False
            message = f"Required block matching '{selector}' was not found."

        return {
            "rule_id": rule_id,
            "title": title,
            "severity": severity,
            "passed": bool(passed),
            "control_ref": control_ref,
            "matched_lines": matched,
            "message": message,
            "remediation_hint": remediation_hint,
            "rule_type": rule_type,
        }

    def _apply_rule(
        self, rule_type: str, pattern: str, scope: str, full_text: str
    ) -> tuple[bool, list[str], str | None]:
        if rule_type not in _RULE_TYPES:
            return True, [], f"Unknown rule_type '{rule_type}' treated as pass."

        if rule_type == "regex_required":
            hits = _matching_lines(pattern, scope)
            if hits:
                return True, hits, None
            return False, [], f"Required pattern '{pattern}' not found."

        if rule_type == "regex_forbidden":
            hits = _matching_lines(pattern, scope)
            if hits:
                return False, hits, f"Forbidden pattern '{pattern}' is present."
            return True, [], None

        if rule_type == "block_contains":
            hits = _matching_lines(pattern, scope)
            if hits:
                return True, hits, None
            return False, [], f"Block does not contain required pattern '{pattern}'."

        if rule_type == "exact_line":
            target = pattern.strip()
            matched = [ln.rstrip() for ln in scope.splitlines() if ln.strip() == target]
            if matched:
                return True, matched, None
            return False, [], f"Exact line '{target}' not found."

        if rule_type == "min_line_count":
            try:
                threshold = int(float(pattern))
            except (TypeError, ValueError):
                return True, [], f"Invalid min_line_count threshold '{pattern}'."
            count = len([ln for ln in scope.splitlines() if ln.strip()])
            if count >= threshold:
                return True, [], None
            return False, [], f"Line count {count} below minimum {threshold}."

        # json_path
        try:
            payload = json.loads(full_text)
        except (json.JSONDecodeError, TypeError):
            return False, [], "Content is not valid JSON for json_path rule."
        found, value = _resolve_json_path(pattern, payload)
        if found and value not in (None, "", [], {}):
            return True, [], None
        return False, [], f"JSON path '{pattern}' did not resolve to a value."

    def evaluate_rules(
        self, rules: Sequence[Any], content: str
    ) -> dict[str, Any]:
        """Evaluate a raw rule list without a policy object (helper for tests)."""
        return self.evaluate(type("P", (), {"rules_json": list(rules)})(), content)


__all__ = ["ComplianceEngine"]