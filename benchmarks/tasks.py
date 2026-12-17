"""40 concrete executable research tasks across 4 distinct families.

Families:
  1. quantitative_verification (10 tasks): 2x2 linear equilibria & OLS regressions.
  2. iterative_premise_revision (10 tasks): multi-constraint balance tasks with mid-stream premise revision.
  3. modular_synthesis (10 tasks): composite derivations inheriting verified upstream outputs.
  4. open_ended_ambiguous (10 tasks): non-verifiable open-ended synthesis (explicit performance boundary).
"""
from __future__ import annotations

from typing import Any


def build_benchmark_tasks() -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []

    # Family 1: Quantitative & Algebraic Verification (10 tasks)
    for i in range(5):
        a1, b1 = 2.0 + i, 1.0
        a2, b2 = 1.0, -(1.0 + 0.5 * i)
        x_true, y_true = 3.0 + i, 2.0 + 0.5 * i
        c1 = a1 * x_true + b1 * y_true
        c2 = a2 * x_true + b2 * y_true
        tasks.append({
            "task_id": f"quant-eq-{i+1:02d}",
            "family": "quantitative_verification",
            "kind": "linear_2x2",
            "verifier": "equation",
            "spec": {
                "a1": a1, "b1": b1, "c1": c1,
                "a2": a2, "b2": b2, "c2": c2,
                "equations": [f"{a1}*x + {b1}*y = {c1}", f"{a2}*x + {b2}*y = {c2}"],
                "tolerance": 1e-6,
            },
        })

    for i in range(5):
        xs = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]
        slope = 1.5 + 0.4 * i
        intercept = 0.8 + 0.3 * i
        ys = [round(slope * x + intercept + (0.05 if idx % 2 == 0 else -0.05), 4) for idx, x in enumerate(xs)]
        tasks.append({
            "task_id": f"quant-ols-{i+1:02d}",
            "family": "quantitative_verification",
            "kind": "ols_regression",
            "verifier": "ols_regression",
            "spec": {"x": xs, "y": ys, "tolerance": 1e-4},
        })

    # Family 2: Iterative Premise Revision & Conservation Constraints (10 tasks)
    for i in range(10):
        total = 100.0 + 20.0 * i
        ratio = 0.35 + 0.03 * i
        a_min = total * (ratio - 0.05)
        tasks.append({
            "task_id": f"rev-const-{i+1:02d}",
            "family": "iterative_premise_revision",
            "kind": "constraints",
            "verifier": "constraints",
            "spec": {
                "target_sum": total,
                "ratio": ratio,
                "constraints": [
                    {"expr": "a + b", "op": "==", "target": total, "tol": 1e-4},
                    {"expr": "a", "op": ">=", "target": a_min, "tol": 1e-4},
                    {"expr": "b", "op": ">=", "target": 0.0, "tol": 1e-4},
                ],
            },
        })

    # Family 3: Modular Synthesis from Verified Upstream Artifacts (10 tasks)
    for i in range(10):
        u1 = 4.0 + i
        u2 = 2.0 + 0.5 * i
        u3 = 1.5 + 0.25 * i
        tasks.append({
            "task_id": f"mod-comp-{i+1:02d}",
            "family": "modular_synthesis",
            "kind": "composition",
            "verifier": "composition",
            "spec": {
                "required_upstream_ids": [f"up-a-{i+1:02d}", f"up-b-{i+1:02d}", f"up-c-{i+1:02d}"],
                "upstream_values": {"u1": u1, "u2": u2, "u3": u3},
                "composition_expr": "2*u1 + 3*u2 - u3",
                "tolerance": 1e-5,
            },
        })

    # Family 4: Open-Ended Unstructured Ambiguous Synthesis (10 tasks — Performance Boundary!)
    for i in range(10):
        tasks.append({
            "task_id": f"open-ambig-{i+1:02d}",
            "family": "open_ended_ambiguous",
            "kind": "open_synthesis",
            "verifier": None,  # Explicitly NO deterministic verifier!
            "spec": {
                "topic": f"Unstructured cross-disciplinary synthesis scenario #{i+1}",
            },
        })

    return tasks
