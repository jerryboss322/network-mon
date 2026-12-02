"""Plugin registry and deterministic hook dispatch.

Plugins are declared by a signed-free manifest and registered in-process. The
runtime never imports arbitrary modules from user input: all handlers are
explicitly registered by application code, keeping serverless execution safe.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from app.core.exceptions import ConflictError, NotFoundError, ValidationError

_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{2,63}$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_SECRET_HINT_RE = re.compile(r"(password|secret|token|api[_-]?key|credential)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class PluginManifest:
    """Declarative plugin metadata used for validation and discovery."""

    name: str
    version: str
    description: str = ""
    hooks: tuple[str, ...] = ()
    permissions: tuple[str, ...] = ()
    settings: Mapping[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        if not _NAME_RE.match(self.name):
            raise ValidationError(
                f"Invalid plugin name '{self.name}'", error_code="PLUGIN_NAME_INVALID"
            )
        if not _SEMVER_RE.match(self.version):
            raise ValidationError(
                f"Invalid plugin version '{self.version}'", error_code="PLUGIN_VERSION_INVALID"
            )
        if not self.hooks:
            raise ValidationError(
                "A plugin must declare at least one hook", error_code="PLUGIN_HOOKS_EMPTY"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "hooks": list(self.hooks),
            "permissions": list(self.permissions),
            "settings": redact_settings(self.settings),
        }


def redact_settings(settings: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of plugin settings with secret-like values masked."""
    redacted: dict[str, Any] = {}
    for key, value in settings.items():
        if _SECRET_HINT_RE.search(str(key)):
            redacted[key] = "***"
        elif isinstance(value, Mapping):
            redacted[key] = redact_settings(value)
        else:
            redacted[key] = value
    return redacted


@dataclass(slots=True)
class PluginRecord:
    """Runtime state for a registered plugin."""

    id: str
    manifest: PluginManifest
    enabled: bool = True
    invocation_count: int = 0
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = self.manifest.to_dict()
        payload.update(
            {
                "id": self.id,
                "enabled": self.enabled,
                "invocation_count": self.invocation_count,
                "last_error": self.last_error,
            }
        )
        return payload


@dataclass(slots=True)
class HookResult:
    """Outcome of dispatching one hook to one plugin."""

    plugin: str
    hook: str
    success: bool
    value: Any = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugin": self.plugin,
            "hook": self.hook,
            "success": self.success,
            "value": self.value,
            "error": self.error,
        }


class PluginRegistry:
    """Registry with safe, isolated, best-effort hook dispatch."""

    def __init__(self) -> None:
        self._plugins: dict[str, PluginRecord] = {}
        self._handlers: dict[tuple[str, str], Callable[..., Any]] = {}

    def register(
        self,
        manifest: PluginManifest,
        handlers: Mapping[str, Callable[..., Any]] | None = None,
    ) -> PluginRecord:
        manifest.validate()
        if manifest.name in self._plugins:
            raise ConflictError(
                f"Plugin '{manifest.name}' is already registered",
                error_code="PLUGIN_ALREADY_REGISTERED",
            )
        record = PluginRecord(id=uuid4().hex, manifest=manifest)
        self._plugins[manifest.name] = record
        for hook, handler in (handlers or {}).items():
            if hook not in manifest.hooks:
                raise ValidationError(
                    f"Handler '{hook}' is not declared by plugin '{manifest.name}'",
                    error_code="PLUGIN_HOOK_UNDECLARED",
                )
            self._handlers[(manifest.name, hook)] = handler
        return record

    def unregister(self, name: str) -> None:
        record = self._plugins.get(name)
        if record is None:
            raise NotFoundError(f"Plugin '{name}' not found", error_code="PLUGIN_NOT_FOUND")
        for key in [key for key in self._handlers if key[0] == name]:
            del self._handlers[key]
        del self._plugins[name]

    def get(self, name: str) -> PluginRecord:
        record = self._plugins.get(name)
        if record is None:
            raise NotFoundError(f"Plugin '{name}' not found", error_code="PLUGIN_NOT_FOUND")
        return record

    def list(self, *, enabled_only: bool = False) -> list[dict[str, Any]]:
        records = [
            record
            for record in self._plugins.values()
            if not enabled_only or record.enabled
        ]
        return [record.to_dict() for record in sorted(records, key=lambda item: item.manifest.name)]

    def set_enabled(self, name: str, enabled: bool) -> PluginRecord:
        record = self.get(name)
        record.enabled = bool(enabled)
        return record

    def dispatch(
        self,
        hook: str,
        *,
        payload: Mapping[str, Any] | None = None,
        plugins: Sequence[str] | None = None,
    ) -> list[HookResult]:
        """Invoke handlers for a hook, isolating failures per plugin."""
        selected = list(plugins) if plugins is not None else list(self._plugins)
        results: list[HookResult] = []
        for name in selected:
            record = self._plugins.get(name)
            if record is None or not record.enabled or hook not in record.manifest.hooks:
                continue
            handler = self._handlers.get((name, hook))
            if handler is None:
                results.append(HookResult(name, hook, False, error="handler_not_registered"))
                record.last_error = "handler_not_registered"
                continue
            try:
                value = handler(dict(payload or {}))
                record.invocation_count += 1
                record.last_error = None
                results.append(HookResult(name, hook, True, value=value))
            except Exception as exc:  # plugin failures must not abort the host
                record.last_error = str(exc)
                results.append(HookResult(name, hook, False, error=str(exc)))
        return results

    def health(self) -> dict[str, Any]:
        return {
            "total": len(self._plugins),
            "enabled": len([item for item in self._plugins.values() if item.enabled]),
            "failing": len([item for item in self._plugins.values() if item.last_error]),
            "hooks": sorted({hook for record in self._plugins.values() for hook in record.manifest.hooks}),
        }
