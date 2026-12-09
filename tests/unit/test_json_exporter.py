"""Tests for JsonExporter."""

from __future__ import annotations

import pytest

from app.json_exporter import JsonExporter, JsonExporterConfig, JsonExporterError, JsonExporterResult


def test_config_defaults() -> None:
    cfg = JsonExporterConfig()
    assert cfg.timeout == 30.0
    assert cfg.retries == 3


def test_config_custom() -> None:
    cfg = JsonExporterConfig(timeout=10.0, retries=5, extra={"k": "v"})
    assert cfg.timeout == 10.0
    assert cfg.extra["k"] == "v"


def test_result_success() -> None:
    res = JsonExporterResult(success=True, data={"a": 1}, elapsed_ms=5.0)
    assert res.success
    assert res.data["a"] == 1
    assert res.elapsed_ms == 5.0


def test_result_failure() -> None:
    res = JsonExporterResult(success=False, error="oops")
    assert not res.success
    assert res.error == "oops"


def test_error_cause() -> None:
    try:
        raise ValueError("inner")
    except ValueError as e:
        err = JsonExporterError("wrap", cause=e)
        assert err.cause is e


def test_validate() -> None:
    inst = JsonExporter()
    assert inst.validate({})
    assert not inst.validate("not a dict")


def test_transform() -> None:
    inst = JsonExporter()
    out = inst.transform({"a": 1, "b": 2})
    assert out == {"a": "1", "b": "2"}


def test_execute_echo() -> None:
    inst = JsonExporter()
    res = inst.execute(payload={"key": "val"})
    assert res.success
    assert res.data["echo"]["key"] == "val"


def test_stats() -> None:
    inst = JsonExporter()
    s = inst.stats()
    assert "config" in s

