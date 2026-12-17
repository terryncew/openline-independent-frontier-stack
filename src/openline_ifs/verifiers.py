"""Deterministic verification tools (C002 hardened).

Core OpenLine principle:
    A cryptographic receipt establishes *provenance and integrity*.
    Mathematical or empirical validity requires *independent verification*
    against a receiver-approved specification and bounded tolerance.

All verifiers here are 100% deterministic, zero-network, zero-spend, and
safe-by-construction (no dynamic code execution — only strict AST whitelisted
arithmetic and exact numerical/statistical checks).
"""
from __future__ import annotations

import ast
import math
import operator
import statistics
from dataclasses import dataclass
from typing import Any, Callable

MAX_ALLOWED_TOLERANCE = 1e-3
MAX_EQUATIONS_PER_SPEC = 64
MAX_CONSTRAINTS_PER_SPEC = 64
MAX_DATA_POINTS = 10_000


@dataclass(frozen=True)
class VerificationResult:
    verifier_id: str
    verified: bool
    score: float
    reason: str
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verifier_id": self.verifier_id,
            "verified": self.verified,
            "score": round(self.score, 6),
            "reason": self.reason,
            "metrics": self.metrics,
        }


def _validate_tolerance(raw_tol: Any, *, max_tol: float = MAX_ALLOWED_TOLERANCE) -> tuple[bool, float, str]:
    try:
        tol = float(raw_tol)
    except (TypeError, ValueError):
        return False, 0.0, "non_numeric_tolerance"
    if not math.isfinite(tol) or tol < 0.0:
        return False, 0.0, "invalid_negative_or_nonfinite_tolerance"
    if tol > max_tol:
        return False, tol, f"tolerance_exceeds_receiver_bound:{tol:.3e}>{max_tol:.3e}"
    return True, tol, "ok"


_BIN_OPS: dict[type, Callable[[float, float], float]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Pow: operator.pow,
    ast.Mod: operator.mod,
}
_UNARY_OPS: dict[type, Callable[[float], float]] = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}
_SAFE_FUNCS: dict[str, Callable[..., float]] = {
    "abs": abs,
    "sqrt": math.sqrt,
    "exp": math.exp,
    "log": math.log,
    "sin": math.sin,
    "cos": math.cos,
    "min": min,
    "max": max,
}


def safe_eval_math(expr: str, variables: dict[str, float] | None = None) -> float:
    """Safely evaluate a pure mathematical expression without dynamic Python execution."""
    if not isinstance(expr, str) or len(expr) > 512:
        raise ValueError("expression_invalid_or_too_long")
    tree = ast.parse(expr.strip(), mode="eval")
    env = dict(variables or {})
    env.setdefault("pi", math.pi)
    env.setdefault("e", math.e)

    def _visit(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return _visit(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return float(node.value)
        if isinstance(node, ast.Name):
            if node.id not in env:
                raise ValueError(f"unknown_variable:{node.id}")
            return float(env[node.id])
        if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
            return _UNARY_OPS[type(node.op)](_visit(node.operand))
        if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OPS:
            left = _visit(node.left)
            right = _visit(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("exponent_bound_exceeded")
            return _BIN_OPS[type(node.op)](left, right)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _SAFE_FUNCS:
            args = [_visit(a) for a in node.args]
            return float(_SAFE_FUNCS[node.func.id](*args))
        raise ValueError(f"disallowed_ast_node:{type(node).__name__}")

    val = _visit(tree)
    if not math.isfinite(val):
        raise ValueError("non_finite_result")
    return val


def verify_equation_solution(claim: dict[str, Any], spec: dict[str, Any]) -> VerificationResult:
    """Verify that proposed variable assignments satisfy all equations within bounded tolerance."""
    equations = spec.get("equations", [])
    if not isinstance(equations, list) or not equations or len(equations) > MAX_EQUATIONS_PER_SPEC:
        return VerificationResult("equation_verifier", False, 0.0, "missing_or_oversized_equations", {})

    ok_tol, tol, tol_reason = _validate_tolerance(spec.get("tolerance", 1e-6))
    if not ok_tol:
        return VerificationResult("equation_verifier", False, 0.0, tol_reason, {})

    assignment = claim.get("solution")
    if not isinstance(assignment, dict):
        return VerificationResult("equation_verifier", False, 0.0, "missing_solution", {})

    try:
        numeric_vars = {str(k): float(v) for k, v in assignment.items()}
    except (TypeError, ValueError):
        return VerificationResult("equation_verifier", False, 0.0, "non_numeric_assignment", {})

    residuals: list[float] = []
    for eq in equations:
        try:
            if "=" in eq:
                lhs, rhs = eq.split("=", 1)
                res = abs(safe_eval_math(lhs, numeric_vars) - safe_eval_math(rhs, numeric_vars))
            else:
                res = abs(safe_eval_math(eq, numeric_vars))
            residuals.append(res)
        except Exception as exc:
            return VerificationResult("equation_verifier", False, 0.0, f"eval_error:{exc}", {})

    max_res = max(residuals)
    passed = max_res <= tol
    score = 1.0 if passed else max(0.0, 1.0 - min(1.0, max_res / max(tol * 100.0, 1e-3)))
    return VerificationResult(
        "equation_verifier",
        passed,
        score,
        "ALL_EQUATIONS_SATISFIED" if passed else f"residual_exceeded:{max_res:.3e}>{tol:.3e}",
        {"max_residual": max_res, "tolerance": tol, "equations_checked": len(equations)},
    )


def verify_linear_regression(claim: dict[str, Any], spec: dict[str, Any]) -> VerificationResult:
    """Independently recompute OLS slope, intercept, and R^2 on raw (x, y) data."""
    raw_x = spec.get("x", [])
    raw_y = spec.get("y", [])
    if (
        not isinstance(raw_x, list)
        or not isinstance(raw_y, list)
        or len(raw_x) < 2
        or len(raw_x) != len(raw_y)
        or len(raw_x) > MAX_DATA_POINTS
    ):
        return VerificationResult("ols_regression_verifier", False, 0.0, "invalid_or_oversized_dataset", {})

    ok_tol, tol, tol_reason = _validate_tolerance(spec.get("tolerance", 1e-4))
    if not ok_tol:
        return VerificationResult("ols_regression_verifier", False, 0.0, tol_reason, {})

    try:
        xs = [float(v) for v in raw_x]
        ys = [float(v) for v in raw_y]
    except (TypeError, ValueError):
        return VerificationResult("ols_regression_verifier", False, 0.0, "non_numeric_dataset", {})

    mx = statistics.fmean(xs)
    my = statistics.fmean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0.0:
        return VerificationResult("ols_regression_verifier", False, 0.0, "zero_variance_x", {})
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    slope = sxy / sxx
    intercept = my - slope * mx
    ss_tot = sum((y - my) ** 2 for y in ys)
    ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(xs, ys))
    r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 0 else 1.0

    try:
        c_slope = float(claim["slope"])
        c_intercept = float(claim["intercept"])
        c_r2 = float(claim.get("r2", r2))
    except (KeyError, TypeError, ValueError):
        return VerificationResult("ols_regression_verifier", False, 0.0, "missing_regression_fields", {})

    max_err = max(abs(c_slope - slope), abs(c_intercept - intercept), abs(c_r2 - r2))
    passed = max_err <= tol
    return VerificationResult(
        "ols_regression_verifier",
        passed,
        1.0 if passed else 0.0,
        "OLS_REPRODUCED" if passed else f"ols_mismatch:max_err={max_err:.3e}",
        {
            "expected_slope": round(slope, 6),
            "expected_intercept": round(intercept, 6),
            "expected_r2": round(r2, 6),
            "max_err": max_err,
        },
    )


def verify_conservation_constraints(claim: dict[str, Any], spec: dict[str, Any]) -> VerificationResult:
    """Verify domain conservation laws / inequalities within bounded tolerance."""
    values = claim.get("values")
    constraints = spec.get("constraints", [])
    if (
        not isinstance(values, dict)
        or not isinstance(constraints, list)
        or not constraints
        or len(constraints) > MAX_CONSTRAINTS_PER_SPEC
    ):
        return VerificationResult("constraint_verifier", False, 0.0, "missing_or_oversized_constraints", {})

    try:
        env = {str(k): float(v) for k, v in values.items()}
    except (TypeError, ValueError):
        return VerificationResult("constraint_verifier", False, 0.0, "non_numeric_values", {})

    passed_count = 0
    failures: list[str] = []
    for c in constraints:
        if not isinstance(c, dict) or "expr" not in c or "op" not in c or "target" not in c:
            failures.append("malformed_constraint")
            continue
        ok_tol, tol, tol_reason = _validate_tolerance(c.get("tol", 1e-6))
        if not ok_tol:
            failures.append(tol_reason)
            continue
        expr = c["expr"]
        op = c["op"]
        target = float(c["target"])
        try:
            val = safe_eval_math(expr, env)
        except Exception as exc:
            failures.append(f"{expr}:eval_error:{exc}")
            continue
        ok = (
            abs(val - target) <= tol if op == "==" else
            val <= target + tol if op == "<=" else
            val >= target - tol if op == ">=" else
            val < target if op == "<" else
            val > target if op == ">" else False
        )
        if ok:
            passed_count += 1
        else:
            failures.append(f"{expr}={val:.6g} failed {op} {target}")

    all_ok = passed_count == len(constraints)
    return VerificationResult(
        "constraint_verifier",
        all_ok,
        passed_count / len(constraints),
        "ALL_CONSTRAINTS_SATISFIED" if all_ok else "; ".join(failures[:3]),
        {"passed": passed_count, "total": len(constraints), "failures": failures},
    )


def verify_dependency_composition(claim: dict[str, Any], spec: dict[str, Any]) -> VerificationResult:
    """Verify that a composite research artifact faithfully inherits verified upstream outputs."""
    required_keys = spec.get("required_upstream_ids", [])
    if not isinstance(required_keys, list) or not required_keys:
        return VerificationResult("composition_verifier", False, 0.0, "missing_required_upstream_ids", {})

    ok_tol, tol, tol_reason = _validate_tolerance(spec.get("tolerance", 1e-5))
    if not ok_tol:
        return VerificationResult("composition_verifier", False, 0.0, tol_reason, {})

    expected_formula: str = str(spec.get("composition_expr", ""))
    upstream_values: dict[str, float] = spec.get("upstream_values", {})

    cited = set(claim.get("inherited_artifact_ids", []))
    missing = [k for k in required_keys if k not in cited]
    if missing:
        return VerificationResult(
            "composition_verifier", False, 0.0, f"missing_inherited_artifacts:{missing}", {"missing": missing}
        )
    if expected_formula:
        try:
            expected_val = safe_eval_math(expected_formula, upstream_values)
            claimed_val = float(claim["composite_value"])
        except Exception as exc:
            return VerificationResult("composition_verifier", False, 0.0, f"composition_eval_error:{exc}", {})
        err = abs(claimed_val - expected_val)
        ok = err <= tol
        return VerificationResult(
            "composition_verifier",
            ok,
            1.0 if ok else 0.0,
            "COMPOSITION_VERIFIED" if ok else f"composite_value_mismatch:{err:.3e}",
            {"expected": expected_val, "claimed": claimed_val, "abs_err": err},
        )
    return VerificationResult("composition_verifier", True, 1.0, "INHERITANCE_COMPLETE", {"cited": len(cited)})


VERIFIER_REGISTRY: dict[str, Callable[[dict[str, Any], dict[str, Any]], VerificationResult]] = {
    "equation": verify_equation_solution,
    "ols_regression": verify_linear_regression,
    "constraints": verify_conservation_constraints,
    "composition": verify_dependency_composition,
}


def run_verifier(verifier_name: str, claim: dict[str, Any], spec: dict[str, Any]) -> VerificationResult:
    """Dispatch to a registered deterministic verifier (fails closed on unknown verifier)."""
    fn = VERIFIER_REGISTRY.get(verifier_name)
    if fn is None:
        return VerificationResult(verifier_name, False, 0.0, f"unknown_verifier:{verifier_name}", {})
    return fn(claim, spec)
