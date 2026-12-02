"""Configuration management, compliance, playbook, report, and plugin orchestration.

:class:`AutomationService` implements the network-change and governance domain layer
behind the ``/api/v1/automation`` HTTP router. It coordinates four repositories from
``app.db.repositories.operations``:

- :class:`ConfigSnapshotRepository` — versioned device configuration backups and
  unified diffs with risk scoring and baseline drift detection.
- :class:`ComplianceRepository` — CIS/NIST/PCI/custom policy definitions and scored
  per-device evaluations driven by declarative regex rules.
- :class:`PlaybookRepository` — multi-step remediation workflows with a deterministic,
  dependency-ordered step executor (no real device mutation; safe for serverless).
- :class:`ReportRepository` — recurring report schedules, generated artifacts, and a
  plugin registry with secret redaction.

The service maps between the wire schemas (``content``/``is_baseline``/``slug``) and
the ORM columns (``content_text``/``config_type``/``version_number``), flushes writes,
publishes typed domain events, and writes audit entries. The HTTP layer commits.
"""

from __future__ import annotations

import difflib
import hashlib
import logging
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.automation.compliance_engine import ComplianceEngine
from app.automation.playbook_runner import PlaybookRunner
from app.core.events import (
    Event,
    EventBus,
    compliance_audit_completed_event,
    compliance_violation_event,
    get_event_bus,
    playbook_execution_event,
)
from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.db.base import utcnow
from app.db.repositories.base import PageResult, SortSpec
from app.db.repositories.identity import AuditLogRepository
from app.db.repositories.operations import (
    ComplianceRepository,
    ConfigSnapshotRepository,
    PlaybookRepository,
    ReportRepository,
)
from app.models.enums import AuditAction
from app.schemas.automation import (
    ComplianceStatus,
    ConfigCaptureMethod,
    ConfigType,
    PlaybookRunStatus,
    PlaybookStepType,
    PlaybookTriggerType,
    PluginCategory,
    PluginStatus,
    ReportFormat,
    ReportStatus,
    ReportType,
)
from app.schemas.common import SeverityLevel

logger = logging.getLogger("netpulse.automation")

# ORM string -> wire schema enum (output direction).
_CONFIG_TYPE_BY_MODEL: dict[str, ConfigType] = {
    "running": ConfigType.RUNNING,
    "startup": ConfigType.STARTUP,
    "candidate": ConfigType.CANDIDATE,
    "vlan": ConfigType.VLAN_DATABASE,
    "acl": ConfigType.FIREWALL_POLICY,
    "routing": ConfigType.ROUTING_TABLE,
    "firewall": ConfigType.FIREWALL_POLICY,
    "system_state": ConfigType.SYSTEM_STATE,
}

# Wire schema enum value -> ORM string (input direction; ORM has a strict validator).
_CONFIG_TYPE_TO_MODEL: dict[str, str] = {
    ConfigType.RUNNING.value: "running",
    ConfigType.STARTUP.value: "startup",
    ConfigType.CANDIDATE.value: "candidate",
    ConfigType.VLAN_DATABASE.value: "vlan",
    ConfigType.ROUTING_TABLE.value: "routing",
    ConfigType.FIREWALL_POLICY.value: "firewall",
    ConfigType.SYSTEM_STATE.value: "candidate",
}

_CAPTURE_METHOD_BY_MODEL: dict[str, ConfigCaptureMethod] = {
    "ssh": ConfigCaptureMethod.SSH,
    "telnet": ConfigCaptureMethod.SSH,
    "netconf": ConfigCaptureMethod.NETCONF,
    "restconf": ConfigCaptureMethod.RESTCONF,
    "api": ConfigCaptureMethod.API,
    "snmp": ConfigCaptureMethod.SNMP,
    "console": ConfigCaptureMethod.MANUAL_UPLOAD,
    "upload": ConfigCaptureMethod.MANUAL_UPLOAD,
    "manual": ConfigCaptureMethod.MANUAL_UPLOAD,
    "manual_upload": ConfigCaptureMethod.MANUAL_UPLOAD,
}

_REPORT_TYPE_BY_MODEL: dict[str, ReportType] = {
    "executive_summary": ReportType.EXECUTIVE_SUMMARY,
    "sla": ReportType.AVAILABILITY_SLA,
    "sla_report": ReportType.AVAILABILITY_SLA,
    "availability_sla": ReportType.AVAILABILITY_SLA,
    "compliance": ReportType.COMPLIANCE_AUDIT,
    "compliance_audit": ReportType.COMPLIANCE_AUDIT,
    "capacity": ReportType.CAPACITY_UTILIZATION,
    "capacity_utilization": ReportType.CAPACITY_UTILIZATION,
    "incident": ReportType.ALERT_INCIDENT_REVIEW,
    "alert_incident_review": ReportType.ALERT_INCIDENT_REVIEW,
    "change": ReportType.ALERT_INCIDENT_REVIEW,
    "inventory": ReportType.INVENTORY_ASSET_LEDGER,
    "inventory_asset_ledger": ReportType.INVENTORY_ASSET_LEDGER,
    "top_talkers": ReportType.TOP_TALKERS_FLOW,
    "top_talkers_flow": ReportType.TOP_TALKERS_FLOW,
}

_REPORT_FORMAT_BY_MODEL: dict[str, ReportFormat] = {
    "pdf": ReportFormat.PDF,
    "csv": ReportFormat.CSV,
    "json": ReportFormat.JSON,
    "html": ReportFormat.HTML,
    "markdown": ReportFormat.MARKDOWN,
}

_PLUGIN_CATEGORY_BY_MODEL: dict[str, PluginCategory] = {
    "collector": PluginCategory.COLLECTOR,
    "notifier": PluginCategory.NOTIFIER,
    "enrichment": PluginCategory.ENRICHER,
    "enricher": PluginCategory.ENRICHER,
    "remediation": PluginCategory.REMEDIATOR,
    "remediator": PluginCategory.REMEDIATOR,
    "exporter": PluginCategory.EXPORTER,
    "compliance": PluginCategory.COMPLIANCE,
    "discovery": PluginCategory.DISCOVERY,
}

# Wire schema enum value -> ORM plugin_type (ORM validator uses different names).
_PLUGIN_CATEGORY_TO_MODEL: dict[str, str] = {
    PluginCategory.COLLECTOR.value: "collector",
    PluginCategory.NOTIFIER.value: "notifier",
    PluginCategory.REMEDIATOR.value: "remediation",
    PluginCategory.ENRICHER.value: "enrichment",
    PluginCategory.EXPORTER.value: "exporter",
    PluginCategory.COMPLIANCE.value: "compliance",
    PluginCategory.DISCOVERY.value: "discovery",
}

_PLUGIN_STATUS_BY_HEALTH: dict[str, PluginStatus] = {
    "healthy": PluginStatus.ACTIVE,
    "degraded": PluginStatus.PENDING_VERIFICATION,
    "unhealthy": PluginStatus.ERROR,
    "unknown": PluginStatus.PENDING_VERIFICATION,
    "disabled": PluginStatus.DISABLED,
}

_TRIGGER_BY_MODEL: dict[str, PlaybookTriggerType] = {
    "manual": PlaybookTriggerType.MANUAL,
    "alert": PlaybookTriggerType.ALERT_RULE,
    "incident": PlaybookTriggerType.ALERT_RULE,
    "schedule": PlaybookTriggerType.SCHEDULED,
    "scheduled": PlaybookTriggerType.SCHEDULED,
    "webhook": PlaybookTriggerType.WEBHOOK,
    "drift": PlaybookTriggerType.COMPLIANCE_DRIFT,
    "compliance": PlaybookTriggerType.COMPLIANCE_DRIFT,
}

# Wire schema enum value -> ORM trigger_type (ORM validator uses different names).
_TRIGGER_TO_MODEL: dict[str, str] = {
    PlaybookTriggerType.MANUAL.value: "manual",
    PlaybookTriggerType.ALERT_RULE.value: "alert",
    PlaybookTriggerType.SCHEDULED.value: "schedule",
    PlaybookTriggerType.WEBHOOK.value: "webhook",
    PlaybookTriggerType.COMPLIANCE_DRIFT.value: "drift",
}

_COMMENT_PREFIXES = ("!", "#")


def _enum_value(value: Any) -> Any:
    return value.value if hasattr(value, "value") else value


def _coerce_mapping(data: Mapping[str, Any] | Any) -> Mapping[str, Any]:
    if isinstance(data, Mapping):
        return data
    if hasattr(data, "model_dump"):
        return data.model_dump()
    raise ValidationError("Expected a mapping or Pydantic model instance")


def _strip_config_comments(text: str) -> str:
    out: list[str] = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(_COMMENT_PREFIXES):
            continue
        out.append(line)
    return "\n".join(out)


def _normalize_whitespace(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.splitlines())


class AutomationService:
    """Configuration, compliance, playbook, report, and plugin domain service."""

    def __init__(self, db: Session, *, event_bus: EventBus | None = None) -> None:
        self.db = db
        self.event_bus = event_bus or get_event_bus()
        self.snapshots = ConfigSnapshotRepository(db)
        self.compliance = ComplianceRepository(db)
        self.playbooks = PlaybookRepository(db)
        self.reports = ReportRepository(db)
        self.audit_logs = AuditLogRepository(db)
        self.compliance_engine = ComplianceEngine()
        self.playbook_runner = PlaybookRunner()

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------

    def _publish(self, event: Event) -> None:
        try:
            self.event_bus.publish_sync(event)
        except Exception as exc:  # pragma: no cover
            logger.debug("Failed to publish automation event %s: %s", event.topic, exc)

    def _audit(
        self,
        *,
        org_id: str,
        action: AuditAction | str,
        resource_type: str,
        resource_id: str | None = None,
        summary: str | None = None,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
        before_state: Mapping[str, Any] | None = None,
        after_state: Mapping[str, Any] | None = None,
    ) -> None:
        act = action.value if isinstance(action, AuditAction) else str(action)
        try:
            self.audit_logs.record(
                org_id=org_id,
                action=act,
                resource_type=resource_type,
                resource_id=resource_id,
                summary=summary,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                before_state=before_state,
                after_state=after_state,
                flush=False,
            )
        except Exception as exc:  # pragma: no cover
            logger.debug("Skipping automation audit %s/%s: %s", resource_type, resource_id, exc)

    # ==================================================================
    # Configuration snapshots & diffs
    # ==================================================================

    def _snapshot_to_dict(self, snap: Any, *, include_content: bool = False) -> dict[str, Any]:
        return {
            "id": snap.id,
            "org_id": snap.org_id,
            "device_id": snap.device_id,
            "device_name": getattr(snap, "device_name", None),
            "version_number": int(getattr(snap, "version_number", 1) or 1),
            "config_type": _CONFIG_TYPE_BY_MODEL.get(
                str(getattr(snap, "config_type", "running")).lower(), ConfigType.RUNNING
            ),
            "capture_method": _CAPTURE_METHOD_BY_MODEL.get(
                str(getattr(snap, "capture_method", "ssh")).lower(), ConfigCaptureMethod.SSH
            ),
            "sha256_hash": getattr(snap, "sha256_hash", "")
            or hashlib.sha256((getattr(snap, "content_text", "") or "").encode()).hexdigest(),
            "byte_size": int(getattr(snap, "size_bytes", 0) or 0),
            "line_count": len((getattr(snap, "content_text", "") or "").splitlines()),
            "is_baseline": bool(getattr(snap, "is_baseline", False)),
            "has_drift_from_baseline": bool(getattr(snap, "has_drift", False)),
            "label": getattr(snap, "label", None),
            "captured_at": getattr(snap, "created_at", None),
            "captured_by_user_id": getattr(snap, "captured_by", None),
            "content": getattr(snap, "content_text", None) if include_content else None,
            "metadata": {},
            "created_at": getattr(snap, "created_at", None),
            "updated_at": getattr(snap, "updated_at", None),
        }

    def capture_snapshot(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        device_id = raw.get("device_id")
        if not device_id:
            raise ValidationError("Config snapshot requires a 'device_id'")
        content = str(raw.get("content") or "")
        if not content.strip():
            raise ValidationError("Config snapshot content must not be empty")

        config_type_raw = str(_enum_value(raw.get("config_type") or ConfigType.RUNNING))
        config_type = _CONFIG_TYPE_TO_MODEL.get(config_type_raw, "running")
        capture_method = str(_enum_value(raw.get("capture_method") or ConfigCaptureMethod.SSH))
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()

        # Determine drift vs the latest snapshot of the same type.
        latest = self.snapshots.latest_for_device(
            str(device_id), config_type=config_type, org_id=org_id
        )
        previous_hash = (
            getattr(latest, "sha256_hash", None) if latest is not None else None
        )
        has_drift = previous_hash is not None and previous_hash != digest
        version_number = (
            int(getattr(latest, "version_number", 0) or 0) + 1 if latest is not None else 1
        )

        metadata = dict(raw.get("metadata") or {})
        if raw.get("label"):
            metadata["label"] = str(raw["label"])
        if raw.get("is_baseline"):
            metadata["is_baseline"] = True

        payload: dict[str, Any] = {
            "org_id": org_id,
            "device_id": str(device_id),
            "config_type": config_type,
            "capture_method": capture_method,
            "version_number": version_number,
            "sha256_hash": digest,
            "content_text": content,
            "size_bytes": len(content.encode("utf-8")),
            "captured_by": actor_email or actor_user_id or "system",
            "has_drift": has_drift,
            "previous_snapshot_id": getattr(latest, "id", None) if latest else None,
        }
        snap = self.snapshots.create(payload, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.CONFIG_BACKUP,
            resource_type="config_snapshot",
            resource_id=snap.id,
            summary=f"Captured {config_type} config v{version_number} for device {device_id}",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return self._snapshot_to_dict(snap)

    def list_snapshots(
        self,
        org_id: str,
        *,
        device_id: str | None = None,
        config_type: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> PageResult[Any]:
        filters: dict[str, Any] = {}
        if device_id is not None:
            filters["device_id"] = device_id
        if config_type is not None:
            filters["config_type"] = str(_enum_value(config_type))
        page_result = self.snapshots.paginate(
            page=page, page_size=page_size, filters=filters or None
        )
        return PageResult(
            items=[self._snapshot_to_dict(s) for s in page_result.items],
            total=page_result.total,
            page=page_result.page,
            page_size=page_result.page_size,
            total_pages=page_result.total_pages,
            has_next=page_result.has_next,
            has_prev=page_result.has_prev,
        )

    def get_snapshot(
        self, org_id: str, snapshot_id: str, *, include_content: bool = True
    ) -> dict[str, Any]:
        snap = self.snapshots.get_by_id_or_raise(snapshot_id, org_id=org_id)
        return self._snapshot_to_dict(snap, include_content=include_content)

    def diff_snapshots(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        src_id = raw.get("source_snapshot_id")
        dst_id = raw.get("target_snapshot_id")
        if not src_id or not dst_id:
            raise ValidationError("Both 'source_snapshot_id' and 'target_snapshot_id' are required")
        if src_id == dst_id:
            raise ValidationError("Source and target snapshots must differ")
        context_lines = int(raw.get("context_lines") or 3)
        ignore_ws = bool(raw.get("ignore_whitespace", False))
        ignore_comments = bool(raw.get("ignore_comments", False))

        src = self.snapshots.get_by_id_or_raise(str(src_id), org_id=org_id)
        dst = self.snapshots.get_by_id_or_raise(str(dst_id), org_id=org_id)

        src_text = getattr(src, "content_text", "") or ""
        dst_text = getattr(dst, "content_text", "") or ""
        if ignore_comments:
            src_text = _strip_config_comments(src_text)
            dst_text = _strip_config_comments(dst_text)
        if ignore_ws:
            src_text = _normalize_whitespace(src_text)
            dst_text = _normalize_whitespace(dst_text)

        src_lines = src_text.splitlines(keepends=True)
        dst_lines = dst_text.splitlines(keepends=True)
        diff_lines = list(
            difflib.unified_diff(
                src_lines,
                dst_lines,
                fromfile=f"{getattr(src, 'config_type', 'config')}:v{getattr(src, 'version_number', 1)}",
                tofile=f"{getattr(dst, 'config_type', 'config')}:v{getattr(dst, 'version_number', 1)}",
                n=context_lines,
                lineterm="",
            )
        )
        added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
        removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))
        unified = "\n".join(ln.rstrip("\n") for ln in diff_lines)
        hunks = self._parse_hunks(diff_lines)

        if persist and (added or removed):
            severity = self._assess_diff_severity(unified, added, removed)
            self.snapshots.record_diff(
                {
                    "org_id": org_id,
                    "device_id": dst.device_id,
                    "base_snapshot_id": src.id,
                    "target_snapshot_id": dst.id,
                    "lines_added": added,
                    "lines_removed": removed,
                    "unified_diff": unified,
                    "severity_assessment": severity,
                },
                org_id=org_id,
            )
            self._audit(
                org_id=org_id,
                action=AuditAction.CONFIG_DIFF,
                resource_type="config_diff",
                resource_id=dst.id,
                summary=f"Diffed config {src.id}->{dst.id} (+{added}/-{removed})",
                actor_user_id=actor_user_id,
                actor_email=actor_email,
            )

        return {
            "device_id": dst.device_id,
            "source_snapshot_id": src.id,
            "target_snapshot_id": dst.id,
            "source_version": int(getattr(src, "version_number", 1) or 1),
            "target_version": int(getattr(dst, "version_number", 1) or 1),
            "has_changes": bool(added or removed),
            "lines_added": added,
            "lines_removed": removed,
            "unified_diff": unified,
            "hunks": hunks,
            "drift_summary": self._drift_summary(added, removed),
            "computed_at": utcnow(),
        }

    @staticmethod
    def _parse_hunks(diff_lines: Sequence[str]) -> list[dict[str, Any]]:
        hunks: list[dict[str, Any]] = []
        current: dict[str, Any] | None = None
        for line in diff_lines:
            if line.startswith("@@"):
                if current is not None:
                    hunks.append(current)
                m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)", line)
                if m:
                    current = {
                        "old_start": int(m.group(1)),
                        "old_lines": int(m.group(2) or 1),
                        "new_start": int(m.group(3)),
                        "new_lines": int(m.group(4) or 1),
                        "header": line,
                        "lines": [],
                    }
                else:
                    current = {
                        "old_start": 0,
                        "old_lines": 0,
                        "new_start": 0,
                        "new_lines": 0,
                        "header": line,
                        "lines": [],
                    }
            elif current is not None:
                current["lines"].append(line)
        if current is not None:
            hunks.append(current)
        return hunks

    @staticmethod
    def _assess_diff_severity(unified: str, added: int, removed: int) -> str:
        high_re = re.compile(
            r"\b(aaa|access-list|ip access-group|firewall|security-policy|crypto|"
            r"ipsec|password|secret|snmp-server community|router bgp|neighbor)\b",
            re.IGNORECASE,
        )
        total = added + removed
        if total == 0:
            return "none"
        hits = len(high_re.findall(unified))
        if hits >= 3 or (hits >= 1 and total >= 25):
            return "critical"
        if hits >= 1:
            return "high"
        if total >= 20:
            return "medium"
        return "low"

    @staticmethod
    def _drift_summary(added: int, removed: int) -> str | None:
        if added == 0 and removed == 0:
            return None
        return f"{added} line(s) added, {removed} line(s) removed"

    def delete_snapshot(
        self,
        org_id: str,
        snapshot_id: str,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> None:
        snap = self.snapshots.get_by_id_or_raise(snapshot_id, org_id=org_id)
        self.snapshots.delete(snap, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.DELETE,
            resource_type="config_snapshot",
            resource_id=snapshot_id,
            summary=f"Deleted config snapshot {snapshot_id}",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )

    # ==================================================================
    # Compliance
    # ==================================================================

    def _policy_to_dict(self, policy: Any) -> dict[str, Any]:
        return {
            "id": policy.id,
            "org_id": policy.org_id,
            "name": policy.name,
            "slug": getattr(policy, "slug", None)
            or re.sub(r"[^a-z0-9]+", "-", policy.name.lower()).strip("-"),
            "description": getattr(policy, "description", None),
            "framework": getattr(policy, "framework", None),
            "target_vendors": list(getattr(policy, "target_vendors_json", []) or []),
            "target_device_types": list(getattr(policy, "target_device_types_json", []) or []),
            "target_tags": {},
            "rules": list(getattr(policy, "rules_json", []) or []),
            "is_enabled": bool(getattr(policy, "enabled", True)),
            "auto_evaluate_on_backup": bool(getattr(policy, "auto_evaluate_on_backup", True)),
            "remediation_playbook_id": getattr(policy, "remediation_playbook_id", None),
            "last_evaluated_at": getattr(policy, "last_evaluated_at", None),
            "avg_score_pct": getattr(policy, "avg_score_pct", None),
            "created_at": getattr(policy, "created_at", None),
            "updated_at": getattr(policy, "updated_at", None),
        }

    def create_policy(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        name = str(raw.get("name") or "").strip()
        if len(name) < 2:
            raise ValidationError("Compliance policy name must be at least 2 characters")
        rules = [dict(r) if isinstance(r, Mapping) else dict(r) for r in (raw.get("rules") or [])]
        if not rules:
            raise ValidationError("Compliance policy requires at least one rule")
        payload: dict[str, Any] = {
            "org_id": org_id,
            "name": name,
            "framework": raw.get("framework") or "custom",
            "version": str(raw.get("version") or "1.0"),
            "description": raw.get("description"),
            "rules_json": rules,
            "target_vendors_json": [str(v) for v in (raw.get("target_vendors") or [])],
            "enabled": bool(raw.get("is_enabled", True)),
        }
        policy = self.compliance.create(payload, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.CREATE,
            resource_type="compliance_policy",
            resource_id=policy.id,
            summary=f"Created compliance policy '{name}' ({len(rules)} rules)",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return self._policy_to_dict(policy)

    def list_policies(
        self,
        org_id: str,
        *,
        framework: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> PageResult[Any]:
        filters = {"framework": framework} if framework else None
        page_result = self.compliance.paginate(
            page=page, page_size=page_size, filters=filters
        )
        return PageResult(
            items=[self._policy_to_dict(p) for p in page_result.items],
            total=page_result.total,
            page=page_result.page,
            page_size=page_result.page_size,
            total_pages=page_result.total_pages,
            has_next=page_result.has_next,
            has_prev=page_result.has_prev,
        )

    def get_policy(self, org_id: str, policy_id: str) -> dict[str, Any]:
        policy = self.compliance.get_by_id_or_raise(policy_id, org_id=org_id)
        return self._policy_to_dict(policy)

    def update_policy(
        self,
        org_id: str,
        policy_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        policy = self.compliance.get_by_id_or_raise(policy_id, org_id=org_id)
        raw = _coerce_mapping(data)
        patch: dict[str, Any] = {}
        if raw.get("name") is not None:
            patch["name"] = str(raw["name"]).strip()
        if raw.get("description") is not None:
            patch["description"] = raw["description"]
        if raw.get("framework") is not None:
            patch["framework"] = raw["framework"]
        if raw.get("rules") is not None:
            patch["rules_json"] = [dict(r) for r in raw["rules"]]
        if raw.get("target_vendors") is not None:
            patch["target_vendors_json"] = [str(v) for v in raw["target_vendors"]]
        if raw.get("is_enabled") is not None:
            patch["enabled"] = bool(raw["is_enabled"])
        if not patch:
            raise ValidationError("No updatable fields supplied for compliance policy")
        policy = self.compliance.update(policy, patch, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.UPDATE,
            resource_type="compliance_policy",
            resource_id=policy.id,
            summary=f"Updated compliance policy '{policy.name}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return self._policy_to_dict(policy)

    def delete_policy(
        self,
        org_id: str,
        policy_id: str,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> None:
        policy = self.compliance.get_by_id_or_raise(policy_id, org_id=org_id)
        self.compliance.soft_delete(policy, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.DELETE,
            resource_type="compliance_policy",
            resource_id=policy_id,
            summary=f"Deleted compliance policy '{policy.name}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )

    def evaluate_compliance(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> list[dict[str, Any]]:
        raw = _coerce_mapping(data)
        policy_id = raw.get("policy_id")
        if not policy_id:
            raise ValidationError("Compliance evaluation requires a 'policy_id'")
        policy = self.compliance.get_by_id_or_raise(str(policy_id), org_id=org_id)
        device_ids = [str(d) for d in (raw.get("device_ids") or [])]
        snapshot_id = raw.get("snapshot_id")

        if not device_ids and snapshot_id:
            snap = self.snapshots.get_by_id_or_raise(str(snapshot_id), org_id=org_id)
            device_ids = [snap.device_id]
        if not device_ids:
            raise ValidationError("Compliance evaluation requires device_ids or a snapshot_id")

        results: list[dict[str, Any]] = []
        for device_id in device_ids:
            snap = None
            if snapshot_id:
                snap = self.snapshots.get_by_id_or_raise(str(snapshot_id), org_id=org_id)
            else:
                snap = self.snapshots.latest_for_device(device_id, org_id=org_id)
            content = getattr(snap, "content_text", "") if snap is not None else ""
            eval_result = self.compliance_engine.evaluate(policy, content)
            record = {
                "org_id": org_id,
                "policy_id": policy.id,
                "device_id": device_id,
                "snapshot_id": getattr(snap, "id", None) if snap is not None else None,
                "status": eval_result["status"],
                "score_pct": eval_result["score_pct"],
                "passed_count": eval_result["passed_count"],
                "failed_count": eval_result["failed_count"],
                "findings_json": eval_result["findings"],
                "evaluated_at": utcnow(),
            }
            persisted = self.compliance.record_evaluation(record, org_id=org_id)
            payload = self._evaluation_to_dict(persisted, policy)
            results.append(payload)
            if eval_result["failed_count"] > 0:
                failed_findings = [
                    f for f in eval_result["findings"] if not f.get("passed", False)
                ]
                worst = self._worst_severity(
                    [f.get("severity", "high") for f in failed_findings]
                )
                self._publish(
                    compliance_violation_event(
                        org_id=org_id,
                        policy_id=policy.id,
                        policy_name=policy.name,
                        device_id=device_id,
                        severity=worst,
                        violated_rules=[str(f.get("rule_id", "")) for f in failed_findings],
                    )
                )
        total_pass = sum(1 for r in results if r["status"] == ComplianceStatus.PASS)
        total_fail = sum(1 for r in results if r["status"] == ComplianceStatus.FAIL)
        avg_score = (
            round(sum(r["score_pct"] for r in results) / len(results), 2) if results else 0.0
        )
        self._publish(
            compliance_audit_completed_event(
                org_id=org_id,
                audit_id=policy.id,
                devices_checked=len(device_ids),
                passed=total_pass,
                failed=total_fail,
                score_pct=avg_score,
            )
        )
        self._audit(
            org_id=org_id,
            action=AuditAction.COMPLIANCE_EVAL,
            resource_type="compliance_policy",
            resource_id=policy.id,
            summary=f"Evaluated compliance policy '{policy.name}' across {len(device_ids)} device(s)",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return results

    def _evaluation_to_dict(self, ev: Any, policy: Any) -> dict[str, Any]:
        findings = list(getattr(ev, "findings_json", []) or [])
        passed = int(getattr(ev, "passed_count", 0) or 0)
        failed = int(getattr(ev, "failed_count", 0) or 0)
        rule_results = [
            {
                "rule_id": f.get("rule_id", ""),
                "title": f.get("title", ""),
                "severity": self._severity(f.get("severity")),
                "status": ComplianceStatus.PASS
                if f.get("passed")
                else ComplianceStatus.FAIL,
                "control_ref": f.get("control_ref"),
                "matched_lines": list(f.get("matched_lines", []) or []),
                "message": f.get("message"),
                "remediation_hint": f.get("remediation_hint"),
            }
            for f in findings
        ]
        return {
            "id": ev.id,
            "org_id": ev.org_id,
            "policy_id": ev.policy_id,
            "policy_name": policy.name,
            "device_id": ev.device_id,
            "device_name": None,
            "snapshot_id": getattr(ev, "snapshot_id", None),
            "status": self._compliance_status(getattr(ev, "status", "pending")),
            "score_pct": float(getattr(ev, "score_pct", 0.0) or 0.0),
            "total_rules": passed + failed,
            "passed_rules": passed,
            "failed_rules": failed,
            "warning_rules": 0,
            "rule_results": rule_results,
            "evaluated_at": getattr(ev, "evaluated_at", None),
            "created_at": getattr(ev, "created_at", None),
            "updated_at": getattr(ev, "updated_at", None),
        }

    @staticmethod
    def _severity(raw: Any) -> SeverityLevel:
        try:
            return SeverityLevel(str(raw).lower())
        except ValueError:
            return SeverityLevel.HIGH

    @staticmethod
    def _worst_severity(values: Sequence[Any]) -> str:
        order = ["info", "low", "warning", "high", "critical"]
        worst = "warning"
        for raw in values:
            token = str(raw).lower()
            if token in order and order.index(token) > order.index(worst):
                worst = token
        return worst

    @staticmethod
    def _compliance_status(raw: Any) -> ComplianceStatus:
        mapping = {
            "compliant": ComplianceStatus.PASS,
            "pass": ComplianceStatus.PASS,
            "passed": ComplianceStatus.PASS,
            "non_compliant": ComplianceStatus.FAIL,
            "fail": ComplianceStatus.FAIL,
            "failed": ComplianceStatus.FAIL,
            "partial": ComplianceStatus.WARNING,
            "warning": ComplianceStatus.WARNING,
            "pending": ComplianceStatus.SKIPPED,
            "skipped": ComplianceStatus.SKIPPED,
            "error": ComplianceStatus.ERROR,
        }
        return mapping.get(str(raw).lower(), ComplianceStatus.SKIPPED)

    def list_evaluations(
        self,
        org_id: str,
        *,
        policy_id: str | None = None,
        device_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        evals = self.compliance.list_evaluations(
            policy_id=policy_id, device_id=device_id, status=status, limit=limit, org_id=org_id
        )
        policy_cache: dict[str, Any] = {}
        out: list[dict[str, Any]] = []
        for ev in evals:
            pid = str(getattr(ev, "policy_id", ""))
            if pid not in policy_cache:
                try:
                    policy_cache[pid] = self.compliance.get_by_id(pid, org_id=org_id)
                except Exception:  # pragma: no cover
                    policy_cache[pid] = None
            policy = policy_cache[pid]
            out.append(
                self._evaluation_to_dict(
                    ev,
                    policy
                    or type("P", (), {"name": None})(),
                )
            )
        return out

    def posture_summary(self, org_id: str) -> dict[str, Any]:
        return self.compliance.posture_summary(org_id=org_id)

    # ==================================================================
    # Playbooks
    # ==================================================================

    def _playbook_to_dict(self, pb: Any, *, run_count: int = 0) -> dict[str, Any]:
        return {
            "id": pb.id,
            "org_id": pb.org_id,
            "name": pb.name,
            "slug": getattr(pb, "slug", None)
            or re.sub(r"[^a-z0-9]+", "-", pb.name.lower()).strip("-"),
            "description": getattr(pb, "description", None),
            "trigger_type": _TRIGGER_BY_MODEL.get(
                str(getattr(pb, "trigger_type", "manual")).lower(), PlaybookTriggerType.MANUAL
            ),
            "schedule_cron": getattr(pb, "schedule_cron", None),
            "is_enabled": bool(getattr(pb, "enabled", True)),
            "supports_dry_run": bool(getattr(pb, "supports_dry_run", True)),
            "require_approval": bool(getattr(pb, "require_approval", False)),
            "max_concurrency": int(getattr(pb, "max_concurrency", 10) or 10),
            "timeout_seconds": int(getattr(pb, "timeout_seconds", 600) or 600),
            "parameters_schema": {},
            "steps": list(getattr(pb, "steps_json", []) or []),
            "run_count": run_count,
            "last_run_at": getattr(pb, "last_run_at", None),
            "last_run_status": getattr(pb, "last_run_status", None),
            "tags": {},
            "created_at": getattr(pb, "created_at", None),
            "updated_at": getattr(pb, "updated_at", None),
        }

    def create_playbook(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        name = str(raw.get("name") or "").strip()
        if len(name) < 2:
            raise ValidationError("Playbook name must be at least 2 characters")
        steps = [dict(s) if isinstance(s, Mapping) else dict(s) for s in (raw.get("steps") or [])]
        if not steps:
            raise ValidationError("Playbook requires at least one step")
        # Validate the step DAG for cycles / unknown dependencies.
        self.playbook_runner.validate_steps(steps)

        trigger_raw = str(_enum_value(raw.get("trigger_type") or PlaybookTriggerType.MANUAL))
        trigger = _TRIGGER_TO_MODEL.get(trigger_raw, "manual")
        payload: dict[str, Any] = {
            "org_id": org_id,
            "name": name,
            "description": raw.get("description"),
            "trigger_type": trigger,
            "trigger_config_json": {},
            "steps_json": steps,
            "timeout_seconds": int(raw.get("timeout_seconds") or 600),
            "require_approval": bool(raw.get("require_approval", False)),
            "enabled": bool(raw.get("is_enabled", True)),
            "version": 1,
        }
        pb = self.playbooks.create(payload, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.CREATE,
            resource_type="playbook",
            resource_id=pb.id,
            summary=f"Created playbook '{name}' ({len(steps)} steps)",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return self._playbook_to_dict(pb)

    def list_playbooks(
        self,
        org_id: str,
        *,
        trigger_type: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> PageResult[Any]:
        filters = {"trigger_type": str(_enum_value(trigger_type))} if trigger_type else None
        page_result = self.playbooks.paginate(
            page=page, page_size=page_size, filters=filters
        )
        counts = self._run_counts(org_id)
        return PageResult(
            items=[self._playbook_to_dict(p, run_count=counts.get(p.id, 0)) for p in page_result.items],
            total=page_result.total,
            page=page_result.page,
            page_size=page_result.page_size,
            total_pages=page_result.total_pages,
            has_next=page_result.has_next,
            has_prev=page_result.has_prev,
        )

    def get_playbook(self, org_id: str, playbook_id: str) -> dict[str, Any]:
        pb = self.playbooks.get_by_id_or_raise(playbook_id, org_id=org_id)
        counts = self._run_counts(org_id)
        return self._playbook_to_dict(pb, run_count=counts.get(pb.id, 0))

    def update_playbook(
        self,
        org_id: str,
        playbook_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        pb = self.playbooks.get_by_id_or_raise(playbook_id, org_id=org_id)
        raw = _coerce_mapping(data)
        patch: dict[str, Any] = {}
        if raw.get("name") is not None:
            patch["name"] = str(raw["name"]).strip()
        if raw.get("description") is not None:
            patch["description"] = raw["description"]
        if raw.get("trigger_type") is not None:
            trigger_raw = str(_enum_value(raw["trigger_type"]))
            patch["trigger_type"] = _TRIGGER_TO_MODEL.get(trigger_raw, "manual")
        if raw.get("steps") is not None:
            self.playbook_runner.validate_steps([dict(s) for s in raw["steps"]])
            patch["steps_json"] = [dict(s) for s in raw["steps"]]
        if raw.get("timeout_seconds") is not None:
            patch["timeout_seconds"] = int(raw["timeout_seconds"])
        if raw.get("require_approval") is not None:
            patch["require_approval"] = bool(raw["require_approval"])
        if raw.get("is_enabled") is not None:
            patch["enabled"] = bool(raw["is_enabled"])
        if not patch:
            raise ValidationError("No updatable fields supplied for playbook")
        pb = self.playbooks.update(pb, patch, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.UPDATE,
            resource_type="playbook",
            resource_id=pb.id,
            summary=f"Updated playbook '{pb.name}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return self.get_playbook(org_id, playbook_id)

    def delete_playbook(
        self,
        org_id: str,
        playbook_id: str,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> None:
        pb = self.playbooks.get_by_id_or_raise(playbook_id, org_id=org_id)
        self.playbooks.soft_delete(pb, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.DELETE,
            resource_type="playbook",
            resource_id=playbook_id,
            summary=f"Deleted playbook '{pb.name}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )

    def _run_counts(self, org_id: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        for run in self.playbooks.list_runs(limit=1000, org_id=org_id):
            pid = str(getattr(run, "playbook_id", ""))
            counts[pid] = counts.get(pid, 0) + 1
        return counts

    def execute_playbook(
        self,
        org_id: str,
        playbook_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        pb = self.playbooks.get_by_id_or_raise(playbook_id, org_id=org_id)
        raw = _coerce_mapping(data)
        dry_run = bool(raw.get("dry_run", False))
        target_devices = [str(d) for d in (raw.get("target_device_ids") or [])]
        parameters = dict(raw.get("parameters") or {})
        reason = raw.get("reason")

        run = self.playbooks.start_run(
            pb.id,
            device_id=target_devices[0] if target_devices else None,
            alert_event_id=raw.get("alert_event_id"),
            triggered_by=actor_email or actor_user_id or "system",
            parameters=parameters,
            org_id=org_id,
        )
        if getattr(pb, "require_approval", False) and not raw.get("approved", False):
            patch = {"status": PlaybookRunStatus.AWAITING_APPROVAL.value}
            self.playbooks._run_repo(org_id=org_id).update(run.id, patch, org_id=org_id)
            self._audit(
                org_id=org_id,
                action=AuditAction.PLAYBOOK_RUN,
                resource_type="playbook_run",
                resource_id=run.id,
                summary=f"Playbook '{pb.name}' awaiting approval",
                actor_user_id=actor_user_id,
                actor_email=actor_email,
            )
            return self._run_to_dict(run, pb, awaiting=True)

        step_results = self.playbook_runner.run(
            steps=list(getattr(pb, "steps_json", []) or []),
            parameters=parameters,
            target_devices=target_devices,
            dry_run=dry_run,
            reason=reason,
        )
        status = step_results["status"]
        self.playbooks.finish_run(
            run.id,
            status=status,
            output=step_results["step_runs"],
            error_message=step_results.get("error_message"),
            org_id=org_id,
        )
        self._publish(
            playbook_execution_event(
                org_id=org_id,
                execution_id=run.id,
                playbook_id=pb.id,
                status=status,
                triggered_by=actor_email or actor_user_id or "system",
                target_device_ids=target_devices,
            )
        )
        self._audit(
            org_id=org_id,
            action=AuditAction.PLAYBOOK_RUN,
            resource_type="playbook_run",
            resource_id=run.id,
            summary=f"Executed playbook '{pb.name}' (status={status}, dry_run={dry_run})",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        refreshed = self.playbooks._run_repo(org_id=org_id).get_by_id(run.id, org_id=org_id)
        return self._run_to_dict(refreshed or run, pb, step_results=step_results)

    def list_playbook_runs(
        self,
        org_id: str,
        *,
        playbook_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        runs = self.playbooks.list_runs(
            playbook_id=playbook_id, status=status, limit=limit, org_id=org_id
        )
        cache: dict[str, Any] = {}
        out: list[dict[str, Any]] = []
        for run in runs:
            pid = str(getattr(run, "playbook_id", ""))
            if pid not in cache:
                cache[pid] = self.playbooks.get_by_id(pid, org_id=org_id)
            out.append(self._run_to_dict(run, cache[pid]))
        return out

    def _run_to_dict(
        self,
        run: Any,
        pb: Any,
        *,
        awaiting: bool = False,
        step_results: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        raw_steps = list(getattr(run, "step_results_json", []) or [])
        if step_results is not None:
            raw_steps = step_results["step_runs"]
        status = PlaybookRunStatus.AWAITING_APPROVAL if awaiting else self._run_status(
            getattr(run, "status", "pending")
        )
        trigger_ctx = dict(getattr(run, "trigger_context_json", {}) or {})
        return {
            "id": run.id,
            "org_id": run.org_id,
            "playbook_id": getattr(run, "playbook_id", None),
            "playbook_name": getattr(pb, "name", None) if pb is not None else None,
            "status": status,
            "trigger_type": _TRIGGER_BY_MODEL.get(
                str(getattr(pb, "trigger_type", "manual")).lower(), PlaybookTriggerType.MANUAL
            )
            if pb is not None
            else PlaybookTriggerType.MANUAL,
            "triggered_by_user_id": getattr(run, "triggered_by", None),
            "approved_by_user_id": None,
            "alert_event_id": trigger_ctx.get("alert_event_id"),
            "incident_id": trigger_ctx.get("incident_id"),
            "dry_run": bool(trigger_ctx.get("dry_run", False)),
            "target_device_ids": [trigger_ctx["device_id"]]
            if trigger_ctx.get("device_id")
            else [],
            "parameters": trigger_ctx,
            "started_at": getattr(run, "started_at", None),
            "completed_at": getattr(run, "completed_at", None),
            "duration_ms": float(getattr(run, "duration_ms", 0) or 0)
            if getattr(run, "duration_ms", None) is not None
            else None,
            "step_runs": self._step_runs(raw_steps),
            "summary": f"{len(raw_steps)} step(s) recorded",
            "error_message": getattr(run, "error_message", None),
            "created_at": getattr(run, "created_at", None),
            "updated_at": getattr(run, "updated_at", None),
        }

    @staticmethod
    def _step_runs(raw_steps: Sequence[Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for step in raw_steps:
            if not isinstance(step, Mapping):
                continue
            out.append(
                {
                    "step_id": str(step.get("step", step.get("step_id", ""))),
                    "step_name": str(step.get("step", step.get("name", ""))),
                    "step_type": AutomationService._step_type(step.get("step_type")),
                    "device_id": step.get("device_id"),
                    "status": AutomationService._run_status(
                        step.get("status", "succeeded")
                    ),
                    "started_at": step.get("started_at"),
                    "completed_at": step.get("timestamp"),
                    "duration_ms": step.get("duration_ms"),
                    "output": step.get("output") or {},
                    "stdout": None,
                    "error_message": step.get("error"),
                }
            )
        return out

    @staticmethod
    def _step_type(raw: Any) -> PlaybookStepType:
        try:
            return PlaybookStepType(str(raw).lower())
        except ValueError:
            return PlaybookStepType.SSH_COMMAND

    @staticmethod
    def _run_status(raw: Any) -> PlaybookRunStatus:
        mapping = {
            "succeeded": PlaybookRunStatus.SUCCEEDED,
            "success": PlaybookRunStatus.SUCCEEDED,
            "ok": PlaybookRunStatus.SUCCEEDED,
            "failed": PlaybookRunStatus.FAILED,
            "error": PlaybookRunStatus.FAILED,
            "running": PlaybookRunStatus.RUNNING,
            "pending": PlaybookRunStatus.PENDING,
            "awaiting_approval": PlaybookRunStatus.AWAITING_APPROVAL,
            "cancelled": PlaybookRunStatus.CANCELLED,
            "timed_out": PlaybookRunStatus.TIMED_OUT,
        }
        return mapping.get(str(raw).lower(), PlaybookRunStatus.PENDING)

    # ==================================================================
    # Reports
    # ==================================================================

    def _schedule_to_dict(self, sched: Any) -> dict[str, Any]:
        return {
            "id": sched.id,
            "org_id": sched.org_id,
            "name": sched.name,
            "description": getattr(sched, "description", None),
            "report_type": _REPORT_TYPE_BY_MODEL.get(
                str(getattr(sched, "report_type", "executive_summary")).lower(),
                ReportType.EXECUTIVE_SUMMARY,
            ),
            "output_format": _REPORT_FORMAT_BY_MODEL.get(
                str(getattr(sched, "report_format", "pdf")).lower(), ReportFormat.PDF
            ),
            "cron_expression": getattr(sched, "cron_expression", "0 8 * * 1"),
            "timezone_name": getattr(sched, "timezone_name", "UTC"),
            "lookback_days": int(getattr(sched, "lookback_days", 7) or 7),
            "recipients": list(getattr(sched, "recipients_json", []) or []),
            "notification_channel_ids": [],
            "site_ids": [],
            "group_ids": [],
            "filters": dict(getattr(sched, "parameters_json", {}) or {}),
            "is_enabled": bool(getattr(sched, "enabled", True)),
            "last_run_at": getattr(sched, "last_run_at", None),
            "next_run_at": getattr(sched, "next_run_at", None),
            "created_at": getattr(sched, "created_at", None),
            "updated_at": getattr(sched, "updated_at", None),
        }

    def create_schedule(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        name = str(raw.get("name") or "").strip()
        if len(name) < 2:
            raise ValidationError("Report schedule name must be at least 2 characters")
        cron = str(raw.get("cron_expression") or "").strip()
        if len(cron.split()) != 5:
            raise ValidationError("cron_expression must contain exactly 5 fields")
        report_type = str(_enum_value(raw.get("report_type") or ReportType.EXECUTIVE_SUMMARY))
        report_format = str(_enum_value(raw.get("output_format") or ReportFormat.PDF))
        payload: dict[str, Any] = {
            "org_id": org_id,
            "name": name,
            "report_type": report_type,
            "report_format": report_format,
            "cron_expression": cron,
            "recipients_json": [str(r) for r in (raw.get("recipients") or [])],
            "parameters_json": dict(raw.get("filters") or {}),
            "enabled": bool(raw.get("is_enabled", True)),
            "next_run_at": utcnow() + timedelta(days=1),
        }
        sched = self.reports.create(payload, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.CREATE,
            resource_type="scheduled_report",
            resource_id=sched.id,
            summary=f"Created report schedule '{name}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return self._schedule_to_dict(sched)

    def list_schedules(
        self,
        org_id: str,
        *,
        page: int = 1,
        page_size: int = 50,
    ) -> PageResult[Any]:
        page_result = self.reports.paginate(page=page, page_size=page_size)
        return PageResult(
            items=[self._schedule_to_dict(s) for s in page_result.items],
            total=page_result.total,
            page=page_result.page,
            page_size=page_result.page_size,
            total_pages=page_result.total_pages,
            has_next=page_result.has_next,
            has_prev=page_result.has_prev,
        )

    def get_schedule(self, org_id: str, schedule_id: str) -> dict[str, Any]:
        sched = self.reports.get_by_id_or_raise(schedule_id, org_id=org_id)
        return self._schedule_to_dict(sched)

    def delete_schedule(
        self,
        org_id: str,
        schedule_id: str,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> None:
        sched = self.reports.get_by_id_or_raise(schedule_id, org_id=org_id)
        self.reports.soft_delete(sched, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.DELETE,
            resource_type="scheduled_report",
            resource_id=schedule_id,
            summary=f"Deleted report schedule '{sched.name}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )

    def generate_report(
        self,
        org_id: str,
        schedule_id: str | None,
        *,
        report_type: str | None = None,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        sched = None
        if schedule_id:
            sched = self.reports.get_by_id_or_raise(schedule_id, org_id=org_id)
        rtype = report_type or (
            str(getattr(sched, "report_type", "executive_summary")) if sched else "executive_summary"
        )
        end = utcnow()
        start = end - timedelta(days=int(getattr(sched, "lookback_days", 7) or 7)) if sched else end - timedelta(days=7)
        summary = self._build_report_summary(org_id, rtype, start, end)
        content = self._render_report(rtype, summary)
        fmt = str(getattr(sched, "report_format", "json")) if sched else "json"
        record = {
            "org_id": org_id,
            "scheduled_report_id": getattr(sched, "id", None) if sched else None,
            "name": f"{rtype.replace('_', ' ').title()} — {end.date().isoformat()}",
            "report_format": fmt,
            "period_start": start,
            "period_end": end,
            "summary_json": summary,
            "content_text": content,
            "size_bytes": len(content.encode("utf-8")),
            "generated_by": actor_email or actor_user_id or "scheduler",
        }
        report = self.reports.record_generated_report(
            record, schedule_id=getattr(sched, "id", None) if sched else None, org_id=org_id
        )
        self._audit(
            org_id=org_id,
            action=AuditAction.REPORT_GENERATE,
            resource_type="generated_report",
            resource_id=report.id,
            summary=f"Generated {rtype} report",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return self._generated_to_dict(report)

    def _build_report_summary(
        self, org_id: str, rtype: str, start: datetime, end: datetime
    ) -> dict[str, Any]:
        summary: dict[str, Any] = {
            "report_type": rtype,
            "period_start": start.isoformat(),
            "period_end": end.isoformat(),
        }
        if rtype in {"compliance", "executive_summary"}:
            summary["compliance"] = self.compliance.posture_summary(org_id=org_id)
        if rtype in {"incident", "executive_summary", "sla", "sla_report"}:
            summary["note"] = "Incident metrics sourced from alerting domain."
        return summary

    @staticmethod
    def _render_report(rtype: str, summary: Mapping[str, Any]) -> str:
        lines = [f"NetPulse {rtype.replace('_', ' ').title()} Report", "=" * 48, ""]
        for key, value in summary.items():
            if isinstance(value, Mapping):
                lines.append(f"{key}:")
                for k, v in value.items():
                    lines.append(f"  - {k}: {v}")
            else:
                lines.append(f"{key}: {value}")
        return "\n".join(lines)

    def _generated_to_dict(self, report: Any) -> dict[str, Any]:
        return {
            "id": report.id,
            "org_id": report.org_id,
            "schedule_id": getattr(report, "scheduled_report_id", None),
            "name": report.name,
            "report_type": _REPORT_TYPE_BY_MODEL.get(
                str(getattr(report, "report_type", "executive_summary")).lower(),
                ReportType.EXECUTIVE_SUMMARY,
            ),
            "output_format": _REPORT_FORMAT_BY_MODEL.get(
                str(getattr(report, "report_format", "json")).lower(), ReportFormat.JSON
            ),
            "status": ReportStatus.READY,
            "period_start": getattr(report, "period_start", None),
            "period_end": getattr(report, "period_end", None),
            "file_size_bytes": int(getattr(report, "size_bytes", 0) or 0),
            "checksum_sha256": hashlib.sha256(
                (getattr(report, "content_text", "") or "").encode()
            ).hexdigest(),
            "download_url": f"/api/v1/automation/reports/{report.id}/content",
            "row_count": None,
            "generated_at": getattr(report, "created_at", None),
            "expires_at": None,
            "summary_metrics": dict(getattr(report, "summary_json", {}) or {}),
            "error_message": None,
            "created_at": getattr(report, "created_at", None),
            "updated_at": getattr(report, "updated_at", None),
        }

    def list_generated_reports(
        self,
        org_id: str,
        *,
        schedule_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        reports = self.reports.list_generated_reports(
            schedule_id=schedule_id, limit=limit, org_id=org_id
        )
        return [self._generated_to_dict(r) for r in reports]

    def get_report_content(self, org_id: str, report_id: str) -> dict[str, Any]:
        from app.db.repositories.base import BaseRepository, resolve_model

        repo = BaseRepository(
            self.db,
            model=resolve_model("app.models.automation", "GeneratedReport"),
            org_id=org_id,
        )
        report = repo.get_by_id_or_raise(report_id, org_id=org_id)
        return {
            "id": report.id,
            "name": report.name,
            "report_format": getattr(report, "report_format", "json"),
            "content": getattr(report, "content_text", ""),
        }

    # ==================================================================
    # Plugins
    # ==================================================================

    def _plugin_to_dict(self, plugin: Any) -> dict[str, Any]:
        health = str(getattr(plugin, "health_status", "unknown")).lower()
        return {
            "id": plugin.id,
            "org_id": plugin.org_id,
            "name": plugin.name,
            "slug": getattr(plugin, "slug", None)
            or re.sub(r"[^a-z0-9]+", "-", plugin.name.lower()).strip("-"),
            "version": getattr(plugin, "version", "1.0.0"),
            "category": _PLUGIN_CATEGORY_BY_MODEL.get(
                str(getattr(plugin, "plugin_type", "collector")).lower(), PluginCategory.COLLECTOR
            ),
            "status": _PLUGIN_STATUS_BY_HEALTH.get(health, PluginStatus.ACTIVE)
            if getattr(plugin, "enabled", True)
            else PluginStatus.DISABLED,
            "description": getattr(plugin, "description", None),
            "author": getattr(plugin, "author", None),
            "entrypoint": getattr(plugin, "entrypoint", None),
            "webhook_url": getattr(plugin, "webhook_url", None),
            "capabilities": list(getattr(plugin, "capabilities_json", []) or []),
            "required_permissions": [],
            "config_schema": dict(getattr(plugin, "config_schema_json", {}) or {}),
            "redacted_config": plugin._masked_config_values()
            if hasattr(plugin, "_masked_config_values")
            else {},
            "is_enabled": bool(getattr(plugin, "enabled", True)),
            "last_invoked_at": getattr(plugin, "last_invoked_at", None),
            "invocation_count": int(getattr(plugin, "invocation_count", 0) or 0),
            "last_error": getattr(plugin, "last_error", None),
            "created_at": getattr(plugin, "created_at", None),
            "updated_at": getattr(plugin, "updated_at", None),
        }

    def register_plugin(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        from app.db.repositories.base import BaseRepository, resolve_model

        raw = _coerce_mapping(data)
        name = str(raw.get("name") or "").strip()
        if len(name) < 2:
            raise ValidationError("Plugin name must be at least 2 characters")
        if not raw.get("entrypoint") and not raw.get("webhook_url"):
            raise ValidationError("Plugin requires either an 'entrypoint' or 'webhook_url'")
        category_raw = str(_enum_value(raw.get("category") or PluginCategory.COLLECTOR))
        category = _PLUGIN_CATEGORY_TO_MODEL.get(category_raw, "collector")
        payload: dict[str, Any] = {
            "org_id": org_id,
            "name": name,
            "plugin_type": category,
            "version": str(raw.get("version") or "1.0.0"),
            "entrypoint": str(raw.get("entrypoint") or raw.get("webhook_url")),
            "config_schema_json": dict(raw.get("config_schema") or {}),
            "config_values_json": dict(raw.get("config") or {}),
            "enabled": bool(raw.get("is_enabled", True)),
            "health_status": "unknown",
        }
        repo = BaseRepository(
            self.db,
            model=resolve_model("app.models.automation", "PluginRegistration"),
            org_id=org_id,
        )
        plugin = repo.create(payload, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.CREATE,
            resource_type="plugin",
            resource_id=plugin.id,
            summary=f"Registered plugin '{name}' ({category})",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return self._plugin_to_dict(plugin)

    def list_plugins(
        self,
        org_id: str,
        *,
        enabled_only: bool = False,
    ) -> list[dict[str, Any]]:
        plugins = self.reports.list_plugins(enabled_only=enabled_only, org_id=org_id)
        return [self._plugin_to_dict(p) for p in plugins]

    def delete_plugin(
        self,
        org_id: str,
        plugin_id: str,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> None:
        from app.db.repositories.base import BaseRepository, resolve_model

        repo = BaseRepository(
            self.db,
            model=resolve_model("app.models.automation", "PluginRegistration"),
            org_id=org_id,
        )
        plugin = repo.get_by_id_or_raise(plugin_id, org_id=org_id)
        repo.soft_delete(plugin, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.DELETE,
            resource_type="plugin",
            resource_id=plugin_id,
            summary=f"Deleted plugin '{plugin.name}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )


__all__ = ["AutomationService"]