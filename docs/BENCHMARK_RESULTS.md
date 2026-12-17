# OpenLine Independent Frontier Stack — Reproducible Benchmark & Simulation Results

- **Generated:** `2026-12-17T01:39:20Z`
- **Important Methodology Qualification:**
  - **Section 1 (Single-Model vs. Coordinated Stack)** is a **synthetic calibrated simulation** (`CalibratedModelAdapter`) evaluating budget allocation and deterministic-tool offloading against explicitly disclosed synthetic model profiles. It is **not** a live empirical measurement of commercial frontier models or real open-weight LLM weights, and makes no `$0` real-model performance claim.
  - **Sections 2 & 3 (Research Mesh Scaling & Adversarial Defense)** measure **live local-process** Ed25519 signing/verification, SQLite WAL persistence, receiver-approved objective verification, and bundle exchange across independent node directories (not wide-area P2P networking or live LLM inference).

## 1. Synthetic Calibrated Simulation — Single-Model Profiles vs. Coordinated Stack (40 Tasks)

### 1A. Strict Matched Total Compute Budget (`120.0 CU`)

| Arm | CU Spent | Det. Tool Calls | Sim. Model Calls | Verifiable Pass (of 30) | Verifiable Acc | Open-Ended Quality (All 10) |
|---|---:|---:|---:|---:|---:|---:|
| `single_small_local_sim` | 80.0 | 0 | 40 | 17/30 | 56.7% | 0.533 |
| `single_frontier_model_sim` | 120.0 | 0 | 6 | 5/30 | 16.7% | 0.000 |
| `openline_ifs_stack` | 75.0 | 30 | 10 | 30/30 | 100.0% | 0.723 |

### 1B. Full-Coverage Budget (`800.0 CU`) — Simulated Policy Boundary

| Arm | CU Spent | Det. Tool Calls | Sim. Model Calls | Verifiable Pass (of 30) | Verifiable Acc | Open-Ended Quality (Attempted) |
|---|---:|---:|---:|---:|---:|---:|
| `single_small_local_sim` | 80.0 | 0 | 40 | 17/30 | 56.7% | 0.533 |
| `single_frontier_model_sim` | 800.0 | 0 | 40 | 28/30 | 93.3% | 0.910 |
| `openline_ifs_stack` | 75.0 | 30 | 10 | 30/30 | 100.0% | 0.723 |

**Simulation Boundary Finding:** In this synthetic calibrated simulation, on deterministically verifiable tasks (30/40), routing to the live local deterministic solver achieves 100.0% (30/30) verified pass rate using 30 local deterministic tool calls (15.0 CU on verifiable tasks) vs. 28/30 at 600.0 synthetic CU for the simulated single frontier profile. On open-ended non-verifiable tasks (10/40, where no deterministic verifier applies), the simulated single frontier profile achieves higher per-task rubric score (0.910 vs. 0.723) when budget is unconstrained (800 CU). These figures illustrate the architectural boundary under synthetic model profiles and do NOT claim measured frontier equivalence.

## 2. Local-Process Research Mesh — Exchange, Persistence & Verification Overhead (`N = 1..16`)

| Nodes (N) | Mesh Solver Calls | Uncoordinated Calls | Duplicated Effort Saved | Compounding Multiplier | Verif Time / Node (ms) | Sync Payload / Node (KB) |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 20 | 20 | 0.00% | 1.00x | 94.08 | 22.31 |
| 2 | 20 | 40 | 50.00% | 2.00x | 87.91 | 22.29 |
| 4 | 20 | 80 | 75.00% | 4.00x | 94.12 | 22.29 |
| 8 | 20 | 160 | 87.50% | 8.00x | 98.02 | 22.29 |
| 16 | 20 | 320 | 93.75% | 16.00x | 98.47 | 22.31 |

## 3. Local-Process Research Mesh — Adversarial Poisoning & Sybil Resistance

| Adversary Share | Attack Envelopes | Rejected (Crypto/Tamper) | Quarantined (Signed False Claims) | False Acceptance Rate | Honest Retained | Defense Time (ms) |
|---:|---:|---:|---:|---:|---:|---:|
| 0% (0/10) | 0 | 0 | 0 | 0.00% | 10/10 | 0.00 |
| 10% (1/10) | 2 | 1 | 1 | 0.00% | 10/10 | 4.37 |
| 25% (2/10) | 6 | 2 | 2 | 0.00% | 10/10 | 20.95 |
| 40% (4/10) | 20 | 4 | 4 | 0.00% | 10/10 | 80.53 |

**Mesh Finding:** Across local-process sovereign nodes scaling from N=1 to N=16 with receiver-approved objective specs, deterministic artifact inheritance saves up to 93.75% of duplicated local solver work (16.0x verified artifact availability per solver call), while Ed25519 + receiver-bound deterministic verification keeps false acceptance at 0.0% even at 40% adversarial participation with sybil endorsements.
