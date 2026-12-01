"""Tests for the safe composite alert expression evaluator."""

from __future__ import annotations

import pytest

from app.alerting.expressions import (
    ExpressionError,
    evaluate_boolean_expression,
    evaluate_expression,
    finite_number,
    referenced_names,
    validate_expression,
)


def test_arithmetic_and_precedence() -> None:
    variables = {"a": 2, "b": 3, "c": 4}
    assert evaluate_expression("1 + 2 * 3", variables) == 7
    assert evaluate_expression("(1 + 2) * 3", variables) == 9
    assert evaluate_expression("a ** b", variables) == 8
    assert evaluate_expression("c // b", variables) == 1
    assert evaluate_expression("c % b", variables) == 1
    assert evaluate_expression("-a + +b", variables) == 1


def test_boolean_comparisons_and_short_circuit() -> None:
    variables = {"cpu": 91.0, "mem": 62.0, "status": "healthy"}
    assert evaluate_boolean_expression("cpu > 85 and mem > 70", variables) is False
    assert evaluate_boolean_expression("cpu > 85 or mem > 70", variables) is True
    assert evaluate_boolean_expression("not (cpu < 85)", variables) is True
    assert evaluate_boolean_expression("0 < cpu <= 100", variables) is True
    assert evaluate_boolean_expression("status == 'healthy'", variables) is True
    assert evaluate_boolean_expression("status in 'healthy,degraded'", variables) is True


def test_allowlisted_functions_and_conditional() -> None:
    variables = {"a": 2.5, "b": 7.5}
    assert evaluate_expression("max(a, b) > 5", variables) is True
    assert evaluate_expression("abs(a - b)", variables) == 5.0
    assert evaluate_expression("round(a) + int(b)", variables) == 9
    assert evaluate_expression("len('abcd')", variables) == 4
    assert evaluate_expression("1 if a < b else 0", variables) == 1


def test_unknown_name_is_rejected() -> None:
    with pytest.raises(ExpressionError, match="unknown metric"):
        evaluate_expression("missing_metric > 1", {"present": 1})


def test_unsafe_syntax_is_rejected() -> None:
    with pytest.raises(ExpressionError):
        evaluate_expression("__import__('os').getcwd()", {})
    with pytest.raises(ExpressionError):
        evaluate_expression("a.__class__", {"a": 1})
    with pytest.raises(ExpressionError):
        evaluate_expression("[x for x in (1, 2)]", {})
    with pytest.raises(ExpressionError):
        evaluate_expression("(lambda: 1)()", {})
    with pytest.raises(ExpressionError):
        evaluate_expression("min(a=1, b=2)", {})
    with pytest.raises(ExpressionError):
        evaluate_expression("foo(1)", {})


def test_runtime_arithmetic_errors_are_wrapped() -> None:
    with pytest.raises(ExpressionError, match="arithmetic evaluation failed"):
        evaluate_expression("10 / 0", {})
    with pytest.raises(ExpressionError, match="comparison failed"):
        evaluate_expression("'a' > 1", {})


def test_syntax_and_length_guards() -> None:
    with pytest.raises(ExpressionError, match="must not be empty"):
        evaluate_expression("   ", {})
    with pytest.raises(ExpressionError, match="syntax"):
        evaluate_expression("a >", {"a": 1})
    with pytest.raises(ExpressionError, match="character limit"):
        evaluate_expression("a" * 2001, {})


def test_boolean_coercion_requires_bool_or_number() -> None:
    assert evaluate_boolean_expression("1", {}) is True
    assert evaluate_boolean_expression("0", {}) is False
    with pytest.raises(ExpressionError, match="boolean or number"):
        evaluate_boolean_expression("'yes'", {})


def test_referenced_names_and_validation() -> None:
    assert referenced_names("cpu > 80 and mem < 90") == ["cpu", "mem"]
    assert referenced_names("max(cpu, mem) > 10") == ["cpu", "mem"]

    with pytest.raises(ExpressionError, match="syntax"):
        referenced_names("cpu >")

    names = validate_expression("cpu > 80 and mem < 90", allowed_names={"cpu", "mem"})
    assert names == ["cpu", "mem"]

    with pytest.raises(ExpressionError, match="unknown metric"):
        validate_expression("cpu > 80 and disk > 90", allowed_names={"cpu", "mem"})


def test_finite_number_helper() -> None:
    assert finite_number("2.5") == 2.5
    with pytest.raises(ExpressionError):
        finite_number("x")
    with pytest.raises(ExpressionError):
        finite_number(float("inf"))
