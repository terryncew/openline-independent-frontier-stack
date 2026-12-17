# Public Scope & License Notice

## License

The **OpenLine Independent Frontier Stack** (`openline-ifs`) is released under the **MIT License** (see [`LICENSE`](LICENSE)).

Copyright (c) 2026 Terrynce White, Independent Researcher.

## Public Release Scope

This repository is a self-contained, local-first public software stack for independent AI-assisted research and decentralized human-intelligence collaboration. It includes:

- **Sovereign Identity & OpenLine Receipts** (`crypto.py`, `verify_receipts.py`): Ed25519 signing, canonical JSON hashing, hash-chained local receipts, and a standalone zero-engine-import verifier.
- **Local-First Living Project Store** (`store.py`): SQLite WAL state store with crash-recoverable workflow checkpoints and portable project bundles.
- **Persistent Authority & Budget Boundaries** (`authority.py`, `budget.py`): Receiver-owned SQLite-backed authority epochs, tamper-resistant signed mandates, durable fail-closed `STOP`, explicit compute/spend caps, and default-off nonlocal and paid dispatch.
- **Modular Model & Tool Adapters** (`adapters.py`, `allocator.py`): Loopback-verified local Ollama adapter, explicitly opted-in OpenAI-compatible HTTP adapter, local deterministic solver, failover chain, budget-aware allocator, verified model succession, and a disclosed synthetic simulator for offline policy testing.
- **Decentralized Research Mesh** (`mesh.py`, `verifiers.py`, `recall.py`): Persistent SQLite mesh state, receiver-approved objective verification specs, digest-pinned dependency verification, permissionless challenge/correction workflows, selective premise withdrawal, and full CLI support (`cli.py`).

## Scope Boundary

This repository contains only public, self-contained interfaces and implementations. It does not require any centralized OpenLine service, commercial API subscription, or private infrastructure to install, test, verify, or operate. Separate unpublished research, private datasets, and non-public systems are outside the scope of this repository and are not included or licensed here.
