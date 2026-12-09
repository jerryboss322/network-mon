"""Tests for NetflowCollector."""

from __future__ import annotations

import pytest

from app.netflow_collector import NetflowCollector, NetflowCollectorConfig, NetflowCollectorError, NetflowCollectorResult


def test_config_defaults() -> None:
    cfg = NetflowCollectorConfig()
    assert cfg.timeout == 30.0
    assert cfg.retries == 3


def test_config_custom() -> None:
    cfg = NetflowCollectorConfig(timeout=10.0, retries=5, extra={"k": "v"})
    assert cfg.timeout == 10.0
    assert cfg.extra["k"] == "v"


def test_result_success() -> None:
    res = NetflowCollectorResult(success=True, data={"a": 1}, elapsed_ms=5.0)
    assert res.success
    assert res.data["a"] == 1
    assert res.elapsed_ms == 5.0


def test_result_failure() -> None:
    res = NetflowCollectorResult(success=False, error="oops")
    assert not res.success
    assert res.error == "oops"


def test_error_cause() -> None:
    try:
        raise ValueError("inner")
    except ValueError as e:
        err = NetflowCollectorError("wrap", cause=e)
        assert err.cause is e


def test_validate() -> None:
    inst = NetflowCollector()
    assert inst.validate({})
    assert not inst.validate("not a dict")


def test_transform() -> None:
    inst = NetflowCollector()
    out = inst.transform({"a": 1, "b": 2})
    assert out == {"a": "1", "b": "2"}


def test_execute_echo() -> None:
    inst = NetflowCollector()
    res = inst.execute(payload={"key": "val"})
    assert res.success
    assert res.data["echo"]["key"] == "val"


def test_stats() -> None:
    inst = NetflowCollector()
    s = inst.stats()
    assert "config" in s

