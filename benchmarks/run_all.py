#!/usr/bin/env python3
"""Run all reproducible OpenLine IFS benchmarks and write JSON + Markdown reports."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

# Allow running directly from repo root without pre-installing
REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.bench_research_mesh import run_research_mesh_benchmark
from benchmarks.bench_single_vs_stack import run_single_vs_stack_benchmark


def format_markdown(results: dict) -> str:
    b1 = results["single_vs_stack"]
    b2 = results["research_mesh"]

    lines = [
        "# OpenLine Independent Frontier Stack — Reproducible Benchmark & Simulation Results",
        "",
        f"- **Generated:** `{results['generated_at_utc']}`",
        "- **Important Methodology Qualification:**",
        "  - **Section 1 (Single-Model vs. Coordinated Stack)** is a **synthetic calibrated simulation** (`CalibratedModelAdapter`) evaluating budget allocation and deterministic-tool offloading against explicitly disclosed synthetic model profiles. It is **not** a live empirical measurement of commercial frontier models or real open-weight LLM weights, and makes no `$0` real-model performance claim.",
        "  - **Sections 2 & 3 (Research Mesh Scaling & Adversarial Defense)** measure **live local-process** Ed25519 signing/verification, SQLite WAL persistence, receiver-approved objective verification, and bundle exchange across independent node directories (not wide-area P2P networking or live LLM inference).",
        "",
        "## 1. Synthetic Calibrated Simulation — Single-Model Profiles vs. Coordinated Stack (40 Tasks)",
        "",
        "### 1A. Strict Matched Total Compute Budget (`120.0 CU`)",
        "",
        "| Arm | CU Spent | Det. Tool Calls | Sim. Model Calls | Verifiable Pass (of 30) | Verifiable Acc | Open-Ended Quality (All 10) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for key in ("single_small_local_sim", "single_frontier_model_sim", "openline_ifs_stack"):
        r = b1["matched_budget_120cu"][key]
        lines.append(
            f"| `{key}` | {r['total_cu_spent']} | {r['deterministic_tool_calls']} | {r['simulated_model_calls']} | "
            f"{r['verifiable_pass_count']}/{r['verifiable_total']} | "
            f"{r['verifiable_accuracy']*100:.1f}% | {r['open_ended_mean_quality_all_tasks']:.3f} |"
        )

    lines += [
        "",
        "### 1B. Full-Coverage Budget (`800.0 CU`) — Simulated Policy Boundary",
        "",
        "| Arm | CU Spent | Det. Tool Calls | Sim. Model Calls | Verifiable Pass (of 30) | Verifiable Acc | Open-Ended Quality (Attempted) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for key in ("single_small_local_sim", "single_frontier_model_sim", "openline_ifs_stack"):
        r = b1["full_coverage_800cu"][key]
        lines.append(
            f"| `{key}` | {r['total_cu_spent']} | {r['deterministic_tool_calls']} | {r['simulated_model_calls']} | "
            f"{r['verifiable_pass_count']}/{r['verifiable_total']} | "
            f"{r['verifiable_accuracy']*100:.1f}% | {r['open_ended_mean_quality_attempted']:.3f} |"
        )

    lines += [
        "",
        f"**Simulation Boundary Finding:** {b1['boundary_finding']}",
        "",
        "## 2. Local-Process Research Mesh — Exchange, Persistence & Verification Overhead (`N = 1..16`)",
        "",
        "| Nodes (N) | Mesh Solver Calls | Uncoordinated Calls | Duplicated Effort Saved | Compounding Multiplier | Verif Time / Node (ms) | Sync Payload / Node (KB) |",
        "|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in b2["scaling_trials"]:
        lines.append(
            f"| {row['num_nodes']} | {row['mesh_total_solver_calls']} | {row['uncoordinated_solver_calls']} | "
            f"{row['duplicated_effort_saved_pct']:.2f}% | {row['effective_knowledge_compounding_multiplier']:.2f}x | "
            f"{row['verification_time_ms_per_node']:.2f} | {row['sync_kbytes_per_node']:.2f} |"
        )

    lines += [
        "",
        "## 3. Local-Process Research Mesh — Adversarial Poisoning & Sybil Resistance",
        "",
        "| Adversary Share | Attack Envelopes | Rejected (Crypto/Tamper) | Quarantined (Signed False Claims) | False Acceptance Rate | Honest Retained | Defense Time (ms) |",
        "|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in b2["adversarial_trials"]:
        lines.append(
            f"| {row['adversary_fraction']*100:.0f}% ({row['adversarial_nodes']}/10) | {row['attack_envelopes_sent']} | "
            f"{row['rejected_forged_or_tampered']} | {row['quarantined_signed_false_claims']} | "
            f"{row['false_acceptance_rate']*100:.2f}% | {row['honest_artifacts_retained']}/{row['honest_artifacts_total']} | "
            f"{row['defense_wall_ms']:.2f} |"
        )

    lines += ["", f"**Mesh Finding:** {b2['summary_finding']}", ""]
    return "\n".join(lines)


def main() -> int:
    t0 = time.perf_counter()
    results = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "single_vs_stack": run_single_vs_stack_benchmark(),
        "research_mesh": run_research_mesh_benchmark(),
    }
    results["total_benchmark_wall_s"] = round(time.perf_counter() - t0, 3)

    out_dir = REPO_ROOT / "docs"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "benchmark_results.json"
    md_path = out_dir / "BENCHMARK_RESULTS.md"
    json_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(format_markdown(results), encoding="utf-8")

    print(f"Benchmarks completed in {results['total_benchmark_wall_s']}s")
    print(f"Wrote: {json_path}")
    print(f"Wrote: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
