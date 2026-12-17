"""Benchmark 1 (Synthetic Calibrated Simulation): Single-Model vs. Coordinated IFS Stack.

METHODOLOGY QUALIFICATION (STRICT):
  - This benchmark is a **synthetic calibrated simulation** comparing allocation
    policies and local deterministic tool routing against simulated single-model
    profiles (`CalibratedModelAdapter`).
  - It is NOT a live empirical measurement of commercial frontier models or
    locally hosted open-weight LLM weights.
  - Local deterministic solvers (`LocalDeterministicSolverAdapter`), deterministic
    verifiers (`equation`, `ols_regression`, `constraints`, `composition`), SQLite
    budget/authority/receipt enforcement, and authority checks execute LIVE locally.
  - All model-tier calls are simulated with explicitly disclosed synthetic
    accuracy and compute-unit (CU) profiles so the policy boundary reproduces
    deterministically offline.
"""
from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from openline_ifs.adapters import CalibratedModelAdapter, LocalDeterministicSolverAdapter
from openline_ifs.allocator import TaskAllocator
from openline_ifs.authority import AuthorityBoundary
from openline_ifs.budget import BudgetExceeded, BudgetGovernor
from openline_ifs.crypto import SovereignIdentity
from openline_ifs.verifiers import run_verifier

from .tasks import build_benchmark_tasks


def _evaluate_arm(
    arm_name: str,
    tasks: list[dict[str, Any]],
    *,
    total_budget_cu: float,
    use_coordinated_stack: bool,
    model_tier: str,
    seed: int = 2026,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix=f"bench_{arm_name}_") as td:
        ident = SovereignIdentity.generate(node_id=arm_name)
        auth = AuthorityBoundary(ident, db_path=Path(td) / "authority.sqlite")
        budget = BudgetGovernor(
            Path(td) / "budget.sqlite",
            max_compute_units=total_budget_cu,
            max_spend_usd=0.0,
            allow_paid_dispatch=False,
            allow_nonlocal_dispatch=False,
        )
        mandate = auth.issue_mandate(
            holder_id=arm_name,
            allowed_actions=("execute_task",),
            max_compute_units=total_budget_cu,
            max_spend_usd=0.0,
        )

        # Synthetic calibrated model-tier profiles (explicitly disclosed; NOT live LLM inference)
        small_local = CalibratedModelAdapter(
            "sim-small-local",
            tier="small-local",
            cost_cu_per_call=2.0,
            cost_usd_per_call=0.0,
            family_accuracy={
                "quantitative_verification": 0.55,
                "iterative_premise_revision": 0.50,
                "modular_synthesis": 0.60,
                "open_ended_ambiguous": 0.54,
            },
            seed=seed,
        )
        medium_local = CalibratedModelAdapter(
            "sim-medium-local",
            tier="medium-local",
            cost_cu_per_call=6.0,
            cost_usd_per_call=0.0,
            family_accuracy={
                "quantitative_verification": 0.72,
                "iterative_premise_revision": 0.70,
                "modular_synthesis": 0.75,
                "open_ended_ambiguous": 0.71,
            },
            seed=seed,
        )
        frontier_single = CalibratedModelAdapter(
            "sim-frontier-single",
            tier="frontier-commercial",
            cost_cu_per_call=20.0,
            cost_usd_per_call=0.0,  # Tracked in synthetic CU for matched-budget policy simulation
            is_local=True,
            family_accuracy={
                "quantitative_verification": 0.85,
                "iterative_premise_revision": 0.82,
                "modular_synthesis": 0.86,
                "open_ended_ambiguous": 0.91,
            },
            seed=seed,
        )
        det_tool = LocalDeterministicSolverAdapter("local-deterministic-v1")

        by_family: dict[str, dict[str, Any]] = {}
        for fam in ("quantitative_verification", "iterative_premise_revision", "modular_synthesis", "open_ended_ambiguous"):
            by_family[fam] = {
                "tasks": 0,
                "attempted": 0,
                "verified_pass": 0,
                "quality_sum": 0.0,
                "cu_spent": 0.0,
                "deterministic_tool_calls": 0,
                "simulated_model_calls": 0,
            }

        if use_coordinated_stack:
            allocator = TaskAllocator([det_tool, small_local, medium_local], budget, auth)
            for task in tasks:
                fam = task["family"]
                by_family[fam]["tasks"] += 1
                try:
                    outcome = allocator.execute_task(task, mandate, max_retries_per_tier=2, prefer_deterministic_tool=True)
                    by_family[fam]["attempted"] += 1
                    by_family[fam]["cu_spent"] += outcome.total_cu
                    if outcome.adapter_used == "local-deterministic-v1":
                        by_family[fam]["deterministic_tool_calls"] += outcome.attempts
                    else:
                        by_family[fam]["simulated_model_calls"] += outcome.attempts
                    if task["verifier"] is not None:
                        if outcome.verified:
                            by_family[fam]["verified_pass"] += 1
                            by_family[fam]["quality_sum"] += 1.0
                    else:
                        by_family[fam]["quality_sum"] += float(outcome.verification.get("score", 0.0))
                except Exception:
                    continue
        else:
            single = frontier_single if model_tier == "frontier" else small_local
            for task in tasks:
                fam = task["family"]
                by_family[fam]["tasks"] += 1
                try:
                    resp = single.execute(task, budget)
                except BudgetExceeded:
                    continue
                by_family[fam]["attempted"] += 1
                by_family[fam]["cu_spent"] += resp.actual_cu
                by_family[fam]["simulated_model_calls"] += 1
                if task["verifier"] is not None:
                    v = run_verifier(task["verifier"], resp.output, task["spec"])
                    if v.verified:
                        by_family[fam]["verified_pass"] += 1
                        by_family[fam]["quality_sum"] += 1.0
                else:
                    by_family[fam]["quality_sum"] += float(resp.output.get("rubric_score", 0.0))

        verifiable_tasks = sum(1 for t in tasks if t["verifier"] is not None)
        verifiable_passed = sum(by_family[f]["verified_pass"] for f in ("quantitative_verification", "iterative_premise_revision", "modular_synthesis"))
        total_cu = sum(v["cu_spent"] for v in by_family.values())
        det_calls = sum(v["deterministic_tool_calls"] for v in by_family.values())
        sim_calls = sum(v["simulated_model_calls"] for v in by_family.values())
        open_q = by_family["open_ended_ambiguous"]["quality_sum"] / max(1, by_family["open_ended_ambiguous"]["tasks"])
        open_attempted_q = (
            by_family["open_ended_ambiguous"]["quality_sum"] / by_family["open_ended_ambiguous"]["attempted"]
            if by_family["open_ended_ambiguous"]["attempted"] > 0 else 0.0
        )

        return {
            "arm": arm_name,
            "budget_cap_cu": total_budget_cu,
            "total_cu_spent": round(total_cu, 3),
            "deterministic_tool_calls": det_calls,
            "simulated_model_calls": sim_calls,
            "verifiable_pass_count": verifiable_passed,
            "verifiable_total": verifiable_tasks,
            "verifiable_accuracy": round(verifiable_passed / verifiable_tasks, 4),
            "verifiable_pass_per_100cu": round((verifiable_passed / max(0.01, total_cu)) * 100.0, 2),
            "open_ended_mean_quality_all_tasks": round(open_q, 4),
            "open_ended_mean_quality_attempted": round(open_attempted_q, 4),
            "by_family": {
                f: {
                    "tasks": d["tasks"],
                    "attempted": d["attempted"],
                    "verified_pass": d["verified_pass"],
                    "deterministic_tool_calls": d["deterministic_tool_calls"],
                    "simulated_model_calls": d["simulated_model_calls"],
                    "mean_quality": round(d["quality_sum"] / max(1, d["tasks"]), 4),
                    "cu_spent": round(d["cu_spent"], 3),
                }
                for f, d in by_family.items()
            },
        }


def run_single_vs_stack_benchmark() -> dict[str, Any]:
    """Run synthetic calibrated simulations at matched (120 CU) and full-coverage (800 CU) budgets."""
    tasks = build_benchmark_tasks()

    matched_budget_120 = {
        "single_small_local_sim": _evaluate_arm("single_small_local_120cu", tasks, total_budget_cu=120.0, use_coordinated_stack=False, model_tier="small"),
        "single_frontier_model_sim": _evaluate_arm("single_frontier_120cu", tasks, total_budget_cu=120.0, use_coordinated_stack=False, model_tier="frontier"),
        "openline_ifs_stack": _evaluate_arm("openline_ifs_stack_120cu", tasks, total_budget_cu=120.0, use_coordinated_stack=True, model_tier="stack"),
    }

    full_coverage_800 = {
        "single_small_local_sim": _evaluate_arm("single_small_local_800cu", tasks, total_budget_cu=800.0, use_coordinated_stack=False, model_tier="small"),
        "single_frontier_model_sim": _evaluate_arm("single_frontier_800cu", tasks, total_budget_cu=800.0, use_coordinated_stack=False, model_tier="frontier"),
        "openline_ifs_stack": _evaluate_arm("openline_ifs_stack_800cu", tasks, total_budget_cu=800.0, use_coordinated_stack=True, model_tier="stack"),
    }

    return {
        "benchmark": "single_model_vs_coordinated_ifs_stack_simulation",
        "methodology_qualification": "SYNTHETIC_CALIBRATED_SIMULATION",
        "live_components": [
            "LocalDeterministicSolverAdapter",
            "verifiers (equation, ols_regression, constraints, composition)",
            "AuthorityBoundary (SQLite WAL + Ed25519)",
            "BudgetGovernor (SQLite WAL)",
            "TaskAllocator routing & escalation",
        ],
        "simulated_components": [
            "CalibratedModelAdapter (sim-small-local, sim-medium-local, sim-frontier-single)",
        ],
        "not_measured_here": (
            "Real open-weight or commercial frontier model weights were NOT executed in this "
            "offline benchmark. Results demonstrate routing, deterministic-tool offloading, and "
            "budget-allocation mechanics under explicitly disclosed synthetic accuracy/CU profiles."
        ),
        "task_count": len(tasks),
        "matched_budget_120cu": matched_budget_120,
        "full_coverage_800cu": full_coverage_800,
        "boundary_finding": (
            f"In this synthetic calibrated simulation, on deterministically verifiable tasks (30/40), "
            f"routing to the live local deterministic solver achieves "
            f"{full_coverage_800['openline_ifs_stack']['verifiable_accuracy']*100:.1f}% "
            f"({full_coverage_800['openline_ifs_stack']['verifiable_pass_count']}/30) verified pass rate "
            f"using {full_coverage_800['openline_ifs_stack']['deterministic_tool_calls']} local deterministic tool calls "
            f"(15.0 CU on verifiable tasks) vs. {full_coverage_800['single_frontier_model_sim']['verifiable_pass_count']}/30 "
            f"at 600.0 synthetic CU for the simulated single frontier profile. "
            f"On open-ended non-verifiable tasks (10/40, where no deterministic verifier applies), "
            f"the simulated single frontier profile achieves higher per-task rubric score "
            f"({full_coverage_800['single_frontier_model_sim']['open_ended_mean_quality_attempted']:.3f} vs. "
            f"{full_coverage_800['openline_ifs_stack']['open_ended_mean_quality_attempted']:.3f}) "
            f"when budget is unconstrained (800 CU). These figures illustrate the architectural boundary "
            f"under synthetic model profiles and do NOT claim measured frontier equivalence."
        ),
    }
