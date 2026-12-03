"""Safe evaluation of composite alert expressions.

Composite alert rules need a small expression language for conditions such as
``cpu_pct > 85 and mem_pct > 70`` or ``max(loss_pct, rtt_ratio) >= 2``. Using
``eval`` would expose the process to arbitrary code execution. This module
parses Python expression syntax with :mod:`ast` and walks a strict node
whitelist instead.

Supported syntax:

- numeric, string, boolean, and ``None`` constants
- variable names resolved from a caller-supplied mapping
- arithmetic: ``+``, ``-``, ``*``, ``/``, ``//``, ``%``, ``**``
- unary: ``+``, ``-``, ``not``
- comparisons: ``==``, ``!=``, ``<``, ``<=``, ``>``, ``>=``, ``in``, ``not in``
- boolean: ``and``, ``or``
- calls to a short allowlist of pure functions (``abs``, ``min``, ``max``,
  ``round``, ``int``, ``float``, ``len``)

Attributes, subscripts, comprehensions, lambdas, walrus, f-strings, and any
other call target are rejected before evaluation.
"""

from __future__ import annotations

import ast
import math
import operator
from collections.abc import Callable, Mapping
from typing import Any

MAX_EXPRESSION_LENGTH = 2000
MAX_AST_NODES = 200
MAX_CALL_ARGS = 8


class ExpressionError(ValueError):
    """Raised when an alert expression is invalid or cannot be evaluated."""


_ALLOWED_BINARY: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}

_ALLOWED_UNARY: dict[type[ast.unaryop], Callable[[Any], Any]] = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Not: operator.not_,
}

_ALLOWED_COMPARE: dict[type[ast.cmpop], Callable[[Any, Any], bool]] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda left, right: left in right,
    ast.NotIn: lambda left, right: left not in right,
}

_ALLOWED_FUNCTIONS: dict[str, Callable[..., Any]] = {
    "abs": abs,
    "min": min,
    "max": max,
    "round": round,
    "int": int,
    "float": float,
    "len": len,
}


def _ensure_length(expression: str) -> str:
    if not isinstance(expression, str):
        raise ExpressionError("expression must be a string")
    source = expression.strip()
    if not source:
        raise ExpressionError("expression must not be empty")
    if len(source) > MAX_EXPRESSION_LENGTH:
        raise ExpressionError(
            f"expression exceeds the {MAX_EXPRESSION_LENGTH}-character limit"
        )
    return source


def _parse(expression: str) -> ast.Expression:
    source = _ensure_length(expression)
    try:
        tree = ast.parse(source, mode="eval")
    except SyntaxError as exc:
        raise ExpressionError(f"invalid expression syntax: {exc.msg}") from exc
    node_count = sum(1 for _ in ast.walk(tree))
    if node_count > MAX_AST_NODES:
        raise ExpressionError(f"expression exceeds the {MAX_AST_NODES}-node limit")
    return tree


def _eval_node(
    node: ast.AST,
    variables: Mapping[str, Any],
    functions: Mapping[str, Callable[..., Any]],
    *,
    depth: int = 0,
) -> Any:
    if depth > MAX_AST_NODES:
        raise ExpressionError("expression nesting is too deep")

    if isinstance(node, ast.Expression):
        return _eval_node(node.body, variables, functions, depth=depth + 1)
    if isinstance(node, ast.Constant):
        value = node.value
        if isinstance(value, (bool, int, float, str)) or value is None:
            return value
        raise ExpressionError(f"unsupported constant type: {type(value).__name__}")
    if isinstance(node, ast.Name):
        if node.id not in variables:
            raise ExpressionError(f"unknown metric or variable '{node.id}'")
        return variables[node.id]
    if isinstance(node, ast.BinOp):
        op_type = type(node.op)
        handler = _ALLOWED_BINARY.get(op_type)
        if handler is None:
            raise ExpressionError(f"unsupported binary operator '{op_type.__name__}'")
        left = _eval_node(node.left, variables, functions, depth=depth + 1)
        right = _eval_node(node.right, variables, functions, depth=depth + 1)
        try:
            return handler(left, right)
        except (ArithmeticError, TypeError, ValueError) as exc:
            raise ExpressionError(f"arithmetic evaluation failed: {exc}") from exc
    if isinstance(node, ast.UnaryOp):
        op_type = type(node.op)
        handler = _ALLOWED_UNARY.get(op_type)
        if handler is None:
            raise ExpressionError(f"unsupported unary operator '{op_type.__name__}'")
        operand = _eval_node(node.operand, variables, functions, depth=depth + 1)
        try:
            return handler(operand)
        except (ArithmeticError, TypeError, ValueError) as exc:
            raise ExpressionError(f"unary evaluation failed: {exc}") from exc
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            value: Any = True
        elif isinstance(node.op, ast.Or):
            value = False
        else:
            raise ExpressionError(f"unsupported boolean operator '{type(node.op).__name__}'")
        for item in node.values:
            current = _eval_node(item, variables, functions, depth=depth + 1)
            if isinstance(node.op, ast.And):
                if not current:
                    return current
                value = current
            else:
                if current:
                    return current
                value = current
        return value
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, variables, functions, depth=depth + 1)
        for op, comparator in zip(node.ops, node.comparators, strict=True):
            handler = _ALLOWED_COMPARE.get(type(op))
            if handler is None:
                raise ExpressionError(f"unsupported comparison '{type(op).__name__}'")
            right = _eval_node(comparator, variables, functions, depth=depth + 1)
            try:
                if not handler(left, right):
                    return False
            except TypeError as exc:
                raise ExpressionError(f"comparison failed: {exc}") from exc
            left = right
        return True
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name):
            raise ExpressionError("only direct calls to allowlisted functions are permitted")
        function_name = node.func.id
        function = functions.get(function_name)
        if function is None:
            raise ExpressionError(f"function '{function_name}' is not allowed")
        if node.keywords:
            raise ExpressionError("keyword arguments are not permitted")
        if len(node.args) > MAX_CALL_ARGS:
            raise ExpressionError(f"function calls are limited to {MAX_CALL_ARGS} arguments")
        arguments = [
            _eval_node(arg, variables, functions, depth=depth + 1) for arg in node.args
        ]
        try:
            return function(*arguments)
        except (ArithmeticError, TypeError, ValueError) as exc:
            raise ExpressionError(f"function '{function_name}' failed: {exc}") from exc
    if isinstance(node, ast.IfExp):
        condition = _eval_node(node.test, variables, functions, depth=depth + 1)
        branch = node.body if condition else node.orelse
        return _eval_node(branch, variables, functions, depth=depth + 1)

    raise ExpressionError(f"unsupported expression element '{type(node).__name__}'")


def evaluate_expression(
    expression: str,
    variables: Mapping[str, Any],
    *,
    functions: Mapping[str, Callable[..., Any]] | None = None,
) -> Any:
    """Evaluate ``expression`` using only allowlisted AST nodes and functions."""
    if not isinstance(variables, Mapping):
        raise ExpressionError("variables must be a mapping")
    tree = _parse(expression)
    allowed_functions = dict(_ALLOWED_FUNCTIONS)
    if functions:
        for name, function in functions.items():
            if not isinstance(name, str) or not callable(function):
                raise ExpressionError("custom functions must be callable and named")
            allowed_functions[name] = function
    return _eval_node(tree, variables, allowed_functions)


def evaluate_boolean_expression(
    expression: str,
    variables: Mapping[str, Any],
    *,
    functions: Mapping[str, Callable[..., Any]] | None = None,
) -> bool:
    """Evaluate an expression and coerce the result to a boolean."""
    result = evaluate_expression(expression, variables, functions=functions)
    if isinstance(result, bool):
        return result
    if isinstance(result, (int, float)):
        return bool(result)
    raise ExpressionError(
        f"expression must produce a boolean or number, got {type(result).__name__}"
    )


def referenced_names(expression: str) -> list[str]:
    """Return variable names referenced by an expression, in first-seen order."""
    tree = _parse(expression)
    names: list[str] = []
    seen: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in _ALLOWED_FUNCTIONS and node.id not in seen:
                seen.add(node.id)
                names.append(node.id)
    return names


def validate_expression(
    expression: str,
    *,
    allowed_names: set[str] | frozenset[str] | None = None,
) -> list[str]:
    """Validate syntax and (optionally) that all referenced names are allowed.

    Returns the referenced variable names. Raises :class:`ExpressionError` when
    the expression is invalid or references an unknown name.
    """
    names = referenced_names(expression)
    if allowed_names is not None:
        unknown = sorted(set(names) - set(allowed_names))
        if unknown:
            raise ExpressionError(
                "unknown metric or variable(s): " + ", ".join(unknown)
            )
    return names


def finite_number(value: Any, *, name: str = "value") -> float:
    """Convert ``value`` to a finite float or raise :class:`ExpressionError`."""
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ExpressionError(f"{name} is not numeric") from exc
    if not math.isfinite(number):
        raise ExpressionError(f"{name} must be finite")
    return number


__all__ = [
    "ExpressionError",
    "MAX_EXPRESSION_LENGTH",
    "evaluate_boolean_expression",
    "evaluate_expression",
    "finite_number",
    "referenced_names",
    "validate_expression",
]
