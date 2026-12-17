# Architecture Overview (`openline-ifs`)

## 1. Sovereign Node Model

Each participant operates a self-contained local directory containing:

- `node_identity.json`: Ed25519 keypair and human-readable `node_id`.
- `research_state.sqlite` (WAL): Living Project records, hash-chained OpenLine receipts, and crash-recoverable workflow checkpoints.
- `mesh_state.sqlite` (WAL): Persisted signed mesh envelopes, receiver-approved objective specifications, and local withdrawals.
- `authority_state.sqlite` (WAL): Monotonic authority epochs, receiver-owned issued mandate records, revoked epochs/holders, and durable `STOP` state + `stop_seq`.
- `budget.sqlite` (WAL): Atomic two-phase (`reserve` / `settle` / `release`) compute-unit and USD budget ledger.
- `recall.sqlite` (WAL): Selective premise withdrawal and multi-support claim dependency ledger.

## 2. Epistemic Separation & Mesh Verification Rules

- **Receipt Integrity (`RECEIPT_VALID`)** verifies only Ed25519 signature validity, canonical `payload_sha256`, `content_sha256`, `author_pub == signer_pub`, schema bounds, packet size (`<= 256 KiB`), and duplicate-ID non-conflict.
- **Receiver-Approved Objective Binding:** An artifact reaches `VERIFIED_REPRODUCED` only when it passes the **receiver's** locally registered specification (`register_objective_spec`) with bounded tolerance (`<= 1e-3`). Author-supplied specifications cannot self-certify claims.
- **Digest-Pinned Dependency Propagation:** Composite/dependent artifacts must reference parents that exist locally, match pinned digests, and hold `VERIFIED_REPRODUCED` standing. Fixed-point recomputation handles out-of-order parent delivery and immediately downgrades children when a parent is withdrawn, refuted, or superseded.
- **Peer Assertions:** `REPRODUCTION` and `CHALLENGE` envelopes are stored as `RECORDED_ASSERTION`. Peer reproductions never promote unverified claims to `VERIFIED_REPRODUCED`; unsupported challenges mark unverified claims `CONTESTED` and never establish `REFUTED`.

## 3. Authority & Dispatch Boundaries

- **Tamper-Resistant Mandates:** Every `Mandate` is Ed25519-signed over its canonical body and cross-checked against the receiver's own persisted `issued_mandates` record in `authority_state.sqlite`. Mutating fields (e.g., via `dataclasses.replace`) fails closed.
- **Durable STOP & Succession:** `stop()` and `advance_epoch()` commit atomically to `authority_state.sqlite` so stopped or revoked epochs remain rejected across process restarts.
- **Pre-Probe Dispatch Gating:** `BudgetGovernor.check_dispatch_policy()` runs before `is_available()` and before any HTTP call. Nonlocal adapters (`not is_loopback_url(base_url)`) are blocked when `allow_nonlocal_dispatch=False`; paid adapters are blocked when `allow_paid_dispatch=False`; prompt lengths and token caps are enforced prior to dispatch; missing HTTP `usage` fields settle conservatively to worst-case reserved CU.
