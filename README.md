# OpenLine Independent Frontier Stack (`openline-ifs`)

**Change the AI. Keep the work.**

**Developer preview v0.1.0.** Free MIT-licensed reference implementation. Start with the offline demo and signed artifact exchange; this is not a hosted service or production security boundary.

A local-first research stack for preserving and independently checking intellectual work. In the released offline demo, two separately initialized research nodes exchange signed artifacts, verify them against receiver-approved specifications, and retain durable project state. The stack is designed for interchangeable AI providers and decentralized collaboration; live cross-provider and wide-area human deployment are not established.

## Core Design Principles

1. **The Individual Researcher Is the Sovereign Node.** Each participant generates a local Ed25519 identity and owns their SQLite research state, authority epochs, and verification policy. Models are interchangeable computational resources.
2. **Receipt Integrity != Truth.** A valid Ed25519 receipt (`RECEIPT_VALID`) proves *provenance and byte integrity* only. Mathematical or empirical validity (`VERIFIED_REPRODUCED`) requires independent validation against a **receiver-approved objective specification** and locally verified parent dependencies.
3. **Peer Assertions Never Auto-Certify or Auto-Refute.** Signed peer `REPRODUCTION` receipts are recorded as peer attestations and never promote an unverified claim to `VERIFIED_REPRODUCED`. Unsupported `CHALLENGE` receipts mark unverified claims `CONTESTED` and never establish `REFUTED` without receiver-validated falsification.
4. **Durable Local Persistence & Scoped Authority.** Signed mesh artifacts, receiver-approved specs, authority epochs, issued mandates, and `STOP` states persist atomically in SQLite (WAL). Modified mandates, revoked epochs, and stale authority snapshots are rejected. STOP does not cancel an already-issued network request.
5. **Zero Automatic Spend & Default-Off Nonlocal Dispatch.** `allow_paid_dispatch=False` and `allow_nonlocal_dispatch=False` by default. Nonlocal HTTP adapters are blocked *before* any outbound network probe unless the operator explicitly opts in.
6. **Zero Centralized Dependency.** Exchange signed JSON bundles asynchronously over any medium (local disk, git, email, USB, or web mirror) and verify receipts with the standalone zero-engine-import verifier (`verify_receipts.py`).

## Quick Start

```bash
python3 -m pip install -e .

# Run the 9-stage zero-spend local demonstration
openline-ifs demo

# Run the complete automated test suite (including C002 release-blocker regressions)
python3 -m unittest discover -s tests -v
python3 -O -m unittest discover -s tests -v
```

## CLI Workflow (Cross-Process Sovereign Mesh)

```bash
# 1. Initialize two independent sovereign researcher nodes
openline-ifs init --state-dir ./alice_node --node-id alice
openline-ifs init --state-dir ./bob_node --node-id bob

# 2. Register a receiver-approved objective specification on each node
openline-ifs register-spec --state-dir ./alice_node \
  --objective-id obj-eq-1 --verifier equation \
  --spec-json '{"equations": ["2*x + y = 10", "x - y = 2"], "tolerance": 1e-6}'

openline-ifs register-spec --state-dir ./bob_node \
  --objective-id obj-eq-1 --verifier equation \
  --spec-json '{"equations": ["2*x + y = 10", "x - y = 2"], "tolerance": 1e-6}'

# 3. Alice signs and submits a verifiable experiment
openline-ifs submit --state-dir ./alice_node \
  --objective-id obj-eq-1 --kind EXPERIMENT --artifact-id eq-01 \
  --title "Equilibrium x=4, y=2" --verifier equation \
  --content-json '{"solution": {"x": 4.0, "y": 2.0}}'

# 4. Export Alice's signed mesh bundle and sync into Bob's node
openline-ifs export-mesh --state-dir ./alice_node --out ./alice_bundle.json
openline-ifs sync-mesh --state-dir ./bob_node --bundle ./alice_bundle.json

# 5. Inspect persisted standing on Bob and verify independently without importing openline_ifs
openline-ifs list --state-dir ./bob_node
python3 verify_receipts.py --state-dir ./bob_node
```

Additional CLI commands: `status`, `challenge`, `reproduce`, `withdraw`, `stop`.

## Benchmarks & Methodology Qualification

Run the reproducible offline suite:

```bash
python3 benchmarks/run_all.py
```

Outputs are written to `docs/BENCHMARK_RESULTS.md` and `docs/benchmark_results.json`.

- **Single-Model vs. Coordinated Stack (`benchmarks/bench_single_vs_stack.py`)** is a **synthetic calibrated simulation** (`CalibratedModelAdapter`) demonstrating budget allocation and local deterministic tool offloading against disclosed synthetic model profiles. It is **not** a live measurement of commercial frontier models or open-weight LLM weights.
- **Research Mesh Scaling & Adversarial Defense (`benchmarks/bench_research_mesh.py`)** measures **live local-process** Ed25519 verification, SQLite WAL persistence, receiver-approved spec binding, and bundle exchange across `N = 1..16` local node directories (not wide-area P2P networking or live LLM inference).

## Preview boundaries

- Exchange signed bundles manually and choose what to share. There is no discovery service, wide-area peer network, pooled GPU scheduler, or verified human identity service.
- Verification is relative to a receiver-selected objective specification, not a proof of arbitrary scientific prose or empirical truth. Human research evaluation remains necessary.
- Model comparisons use simulations; no measured live frontier-model equivalence is claimed. Real inference requires separately installed weights or an authorized endpoint. Compute-unit and USD reservations are operator-configured estimates, not provider billing guarantees.
- Use one active operator/process per node directory. Do not commit or share node state, private keys, API credentials, confidential artifact contents, or other people's work without permission. Exported bundles contain the signed artifact content. This preview is not a hardened sandbox for untrusted host code or a production authorization service.

## Documentation & License

- Installation guide: [`INSTALL.md`](INSTALL.md)
- Architecture overview: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Reproducible benchmark & simulation results: [`docs/BENCHMARK_RESULTS.md`](docs/BENCHMARK_RESULTS.md)
- Public scope & license notice: [`SCOPE_AND_LICENSE_NOTICE.md`](SCOPE_AND_LICENSE_NOTICE.md)
- License: **MIT** ([`LICENSE`](LICENSE))
