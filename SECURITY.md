# Developer preview: security and disclosure

This repository is a local-first research prototype, not a production security product. Use a dedicated local node directory and one active operator process per node. Signing keys are stored locally; protect them with OS permissions and backups. Never publish the state directory. Inspect an exported bundle before sharing: it contains the signed artifact contents, author labels, and licensing information.

Receiver-approved deterministic specifications and pinned dependency digests limit automatic promotion of research artifacts; signatures prove possession of a signing key and byte integrity, not the identity or honesty of a human researcher. Do not regard the supported arithmetic/statistical verifiers as general theorem provers.

STOP prevents new authority admissions based on a current persisted authority snapshot. It does not revoke an already-dispatched external request or protect against a malicious process with access to the host or signing key. Network adapters default to nonlocal dispatch off; HTTP redirects and automatic environment proxies are disabled. An explicitly authorized external API can still incur charges. Use the offline demo to avoid that risk.

Treat imported data as untrusted; the project is not an operating-system sandbox. Do not execute peer-provided code. For a vulnerability, report a minimal reproducible example privately to the repository owner rather than posting signing keys, private data, or live exploit details.
