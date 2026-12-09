"""Tests for InfluxRetention."""

from __future__ import annotations

import pytest

from app.influx_retention import InfluxRetention, InfluxRetentionConfig, InfluxRetentionError, InfluxRetentionResult


def test_config_defaults() -> None:
    cfg = InfluxRetentionConfig()
    assert cfg.timeout == 30.0
    assert cfg.retries == 3


def test_config_custom() -> None:
    cfg = InfluxRetentionConfig(timeout=10.0, retries=5, extra={"k": "v"})
    assert cfg.timeout == 10.0
    assert cfg.extra["k"] == "v"


def test_result_success() -> None:
    res = InfluxRetentionResult(success=True, data={"a": 1}, elapsed_ms=5.0)
    assert res.success
    assert res.data["a"] == 1
    assert res.elapsed_ms == 5.0


def test_result_failure() -> None:
    res = InfluxRetentionResult(success=False, error="oops")
    assert not res.success
    assert res.error == "oops"


def test_error_cause() -> None:
    try:
        raise ValueError("inner")
    except ValueError as e:
        err = InfluxRetentionError("wrap", cause=e)
        assert err.cause is e


def test_validate() -> None:
    inst = InfluxRetention()
    assert inst.validate({})
    assert not inst.validate("not a dict")


def test_transform() -> None:
    inst = InfluxRetention()
    out = inst.transform({"a": 1, "b": 2})
    assert out == {"a": "1", "b": "2"}


def test_execute_echo() -> None:
    inst = InfluxRetention()
    res = inst.execute(payload={"key": "val"})
    assert res.success
    assert res.data["echo"]["key"] == "val"


def test_stats() -> None:
    inst = InfluxRetention()
    s = inst.stats()
    assert "config" in s

