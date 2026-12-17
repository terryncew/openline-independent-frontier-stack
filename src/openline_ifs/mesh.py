"""Decentralized Human-Intelligence Research Mesh (`mesh.py`).

Foundational architectural requirement:
    The individual researcher is the sovereign node. Models are interchangeable
    computational resources. Anyone can join, contribute, inherit verified work,
    challenge or correct conclusions without author permission, and leave or
    change models without losing their intellectual history.

Epistemic separation (strictly enforced in C002):
    - `receipt_status == RECEIPT_VALID` means ONLY that the Ed25519 signature
      and SHA-256 content digest are intact (provenance & integrity).
    - `validity_status` (`VERIFIED_REPRODUCED`, `UNVERIFIED_CLAIM`, `CONTESTED`,
      `REFUTED`, `SUPERSEDED`, `WITHDRAWN`, `QUARANTINED`, `RECORDED_ASSERTION`)
      is computed locally by each sovereign node from receiver-approved
      objective specifications, local dependency standing, and verified
      corrections/counterexamples.
    - Peer `REPRODUCTION` assertions are recorded as peer attestations only;
      they NEVER automatically promote an unverified claim to
      `VERIFIED_REPRODUCED` without receiver-approved validation.
    - Peer `CHALLENGE` assertions without a receiver-validated deterministic
      falsification are recorded as challenges (marking unverified claims
      `CONTESTED`), and NEVER mark an artifact `REFUTED`.
    - All mesh artifacts, receiver-approved objective specs, authority epochs,
      and STOP states persist atomically in SQLite (WAL) across restarts.
"""
from __future__ import annotations

import json
import math
import sqlite3
import time
import uuid
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .authority import AuthorityBoundary
from .budget import BudgetGovernor
from .crypto import (
    ARTIFACT_SCHEMA,
    SovereignIdentity,
    canonical_bytes,
    sha256_hex,
    verify_envelope,
)
from .recall import RecallLedger
from .store import ResearchStore
from .verifiers import MAX_ALLOWED_TOLERANCE, VERIFIER_REGISTRY, VerificationResult, run_verifier

VALID_ARTIFACT_KINDS = (
    "CLAIM",
    "EXPERIMENT",
    "PROOF",
    "CAPABILITY_TEMPLATE",
    "REPRODUCTION",
    "CHALLENGE",
    "CORRECTION",
)

PRIMARY_KNOWLEDGE_KINDS = (
    "CLAIM",
    "EXPERIMENT",
    "PROOF",
    "CAPABILITY_TEMPLATE",
)

MAX_ARTIFACT_BYTES = 262_144  # 256 KiB per signed mesh envelope
MAX_PARENT_REFERENCES = 64


@dataclass
class MeshIngestionResult:
    artifact_id: str
    accepted_into_mesh: bool
    receipt_status: str  # RECEIPT_VALID | REJECTED_CRYPTO | REJECTED_SCHEMA | REJECTED_SIZE | REJECTED_DUPLICATE_ID_CONFLICT
    validity_status: str  # VERIFIED_REPRODUCED | UNVERIFIED_CLAIM | CONTESTED | REFUTED | SUPERSEDED | WITHDRAWN | QUARANTINED | RECORDED_ASSERTION
    reason: str
    verification_time_ms: float


class SovereignResearchNode:
    """A self-sovereign independent researcher node participating in the Research Mesh."""

    def __init__(
        self,
        state_dir: str | Path,
        *,
        node_id: str | None = None,
        hardware_profile: str = "consumer-cpu",
        max_compute_units: float = 1000.0,
        max_spend_usd: float = 0.0,
        allow_paid_dispatch: bool = False,
        allow_nonlocal_dispatch: bool = False,
        seed: bytes | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        ident_path = self.state_dir / "node_identity.json"
        if ident_path.exists():
            self.identity = SovereignIdentity.load(ident_path)
        else:
            self.identity = SovereignIdentity.generate(node_id=node_id, seed=seed)
            self.identity.save(ident_path)

        self.hardware_profile = hardware_profile
        self.store = ResearchStore(self.state_dir, identity=self.identity)
        self.authority = AuthorityBoundary(
            self.identity,
            db_path=self.state_dir / "authority_state.sqlite",
        )
        self.budget = BudgetGovernor(
            self.state_dir / "budget.sqlite",
            max_compute_units=max_compute_units,
            max_spend_usd=max_spend_usd,
            allow_paid_dispatch=allow_paid_dispatch,
            allow_nonlocal_dispatch=allow_nonlocal_dispatch,
        )
        self.recall = RecallLedger(self.state_dir / "recall.sqlite", self.identity)
        self.mesh_db_path = self.state_dir / "mesh_state.sqlite"
        self._init_mesh_db()

        # Local mesh state (rebuilt deterministically from SQLite on restart)
        self.objective_specs: dict[str, dict[str, Any]] = {}
        self.artifacts: dict[str, dict[str, Any]] = {}
        self.local_standing: dict[str, dict[str, Any]] = {}
        self.reproductions: dict[str, list[dict[str, Any]]] = {}
        self.challenges: dict[str, list[dict[str, Any]]] = {}
        self.corrections: dict[str, list[dict[str, Any]]] = {}
        self.withdrawn_ids: dict[str, str] = {}  # artifact_id -> reason
        self.quarantined_ids: set[str] = set()
        self.metrics: dict[str, float] = {
            "ingested_valid_receipts": 0,
            "rejected_forged_or_corrupt": 0,
            "rejected_duplicate_conflicts": 0,
            "quarantined_false_claims": 0,
            "inherited_without_rework": 0,
            "verification_time_ms_total": 0.0,
            "sync_bytes_received": 0,
        }

        self._load_persisted_mesh_state()

    def _init_mesh_db(self) -> None:
        with closing(sqlite3.connect(self.mesh_db_path, timeout=15.0)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS objective_specs (
                    objective_id TEXT PRIMARY KEY,
                    verifier_name TEXT NOT NULL,
                    spec_json TEXT NOT NULL,
                    spec_sha256 TEXT NOT NULL,
                    registered_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mesh_artifacts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    artifact_id TEXT UNIQUE NOT NULL,
                    kind TEXT NOT NULL,
                    objective_id TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    ingested_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mesh_withdrawals (
                    artifact_id TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    withdrawn_at REAL NOT NULL
                );
                """
            )
            conn.commit()

    def _load_persisted_mesh_state(self) -> None:
        """Reload receiver-approved specs, withdrawals, and signed artifacts from SQLite."""
        with closing(sqlite3.connect(self.mesh_db_path, timeout=15.0)) as conn:
            spec_rows = conn.execute(
                "SELECT objective_id, verifier_name, spec_json, spec_sha256 FROM objective_specs"
            ).fetchall()
            for obj_id, vname, sjson, ssha in spec_rows:
                spec_obj = json.loads(sjson)
                if sha256_hex(spec_obj) != ssha:
                    continue
                self.objective_specs[obj_id] = {
                    "objective_id": obj_id,
                    "verifier_name": vname,
                    "spec": spec_obj,
                    "spec_sha256": ssha,
                }

            w_rows = conn.execute("SELECT artifact_id, reason FROM mesh_withdrawals").fetchall()
            for aid, reason in w_rows:
                self.withdrawn_ids[aid] = reason

            art_rows = conn.execute(
                "SELECT artifact_id, payload_sha256, envelope_json FROM mesh_artifacts ORDER BY seq ASC"
            ).fetchall()

        for aid, stored_psha, env_json in art_rows:
            try:
                env = json.loads(env_json)
            except Exception:
                self.quarantined_ids.add(aid)
                continue
            ok, _reason, _ = verify_envelope(env)
            if not ok or env.get("payload_sha256") != stored_psha:
                self.quarantined_ids.add(aid)
                continue
            payload = env["payload"]
            if payload.get("artifact_id") != aid:
                self.quarantined_ids.add(aid)
                continue
            self.artifacts[aid] = env
            kind = payload["kind"]
            target_id = payload.get("target_artifact_id")
            if kind == "REPRODUCTION" and target_id:
                self.reproductions.setdefault(target_id, []).append(payload)
            elif kind == "CHALLENGE" and target_id:
                self.challenges.setdefault(target_id, []).append(payload)
            elif kind == "CORRECTION" and target_id:
                self.corrections.setdefault(target_id, []).append(payload)

        self._recompute_all_standings()

    @property
    def node_id(self) -> str:
        return self.identity.node_id

    @property
    def public_key(self) -> str:
        return self.identity.public_hex

    def register_objective_spec(
        self,
        objective_id: str,
        *,
        verifier_name: str,
        spec: dict[str, Any],
    ) -> dict[str, Any]:
        """Register a receiver-approved verification specification for an objective.

        Only artifacts verified against a receiver-approved spec can reach
        `VERIFIED_REPRODUCED`. Author-supplied specs cannot self-certify claims.
        """
        if not isinstance(objective_id, str) or not objective_id.strip():
            raise ValueError("objective_id must be a non-empty string")
        if verifier_name not in VERIFIER_REGISTRY:
            raise ValueError(f"Unknown verifier: {verifier_name}")
        if not isinstance(spec, dict):
            raise ValueError("spec must be a dict")
        if "tolerance" in spec:
            tol = float(spec["tolerance"])
            if not math.isfinite(tol) or tol < 0.0 or tol > MAX_ALLOWED_TOLERANCE:
                raise ValueError(
                    f"tolerance {tol} out of receiver-allowed bounds [0, {MAX_ALLOWED_TOLERANCE}]"
                )

        spec_bytes = canonical_bytes(spec)
        spec_sha = sha256_hex(spec_bytes)
        now = time.time()
        with closing(sqlite3.connect(self.mesh_db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO objective_specs (objective_id, verifier_name, spec_json, spec_sha256, registered_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(objective_id) DO UPDATE SET
                    verifier_name=excluded.verifier_name,
                    spec_json=excluded.spec_json,
                    spec_sha256=excluded.spec_sha256,
                    registered_at=excluded.registered_at
                """,
                (objective_id, verifier_name, spec_bytes.decode("utf-8"), spec_sha, now),
            )
            conn.commit()

        rec = {
            "objective_id": objective_id,
            "verifier_name": verifier_name,
            "spec": json.loads(spec_bytes.decode("utf-8")),
            "spec_sha256": spec_sha,
        }
        self.objective_specs[objective_id] = rec
        self._recompute_all_standings()
        return rec

    def withdraw_artifact(self, artifact_id: str, *, reason: str = "withdrawn") -> dict[str, Any]:
        """Withdraw/recall an artifact locally and propagate invalidation to dependent compositions."""
        if artifact_id not in self.artifacts:
            raise KeyError(f"Unknown artifact_id: {artifact_id}")
        now = time.time()
        with closing(sqlite3.connect(self.mesh_db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO mesh_withdrawals (artifact_id, reason, withdrawn_at)
                VALUES (?, ?, ?)
                ON CONFLICT(artifact_id) DO UPDATE SET
                    reason=excluded.reason,
                    withdrawn_at=excluded.withdrawn_at
                """,
                (artifact_id, reason, now),
            )
            conn.commit()
        self.withdrawn_ids[artifact_id] = reason
        try:
            self.recall.update_source_state(artifact_id, new_state="REVOKED", reason=reason)
        except KeyError:
            pass
        self._recompute_all_standings()
        return self.local_standing[artifact_id]

    def publish_artifact(
        self,
        *,
        kind: str,
        objective_id: str,
        title: str,
        content: dict[str, Any],
        verifier_name: str | None = None,
        verification_spec: dict[str, Any] | None = None,
        parent_artifact_ids: list[str] | None = None,
        parent_digests: dict[str, str] | None = None,
        target_artifact_id: str | None = None,
        target_digest: str | None = None,
        license_id: str = "CC-BY-4.0",
        artifact_id: str | None = None,
        model_used: str = "local-deterministic",
    ) -> dict[str, Any]:
        """Author and Ed25519-sign a research artifact retaining full attribution and provenance."""
        if kind not in VALID_ARTIFACT_KINDS:
            raise ValueError(f"Unsupported artifact kind: {kind}")
        if not isinstance(objective_id, str) or not objective_id.strip():
            raise ValueError("objective_id must be a non-empty string")
        if not isinstance(content, dict):
            raise ValueError("content must be a dict")

        aid = artifact_id or f"art-{uuid.uuid4().hex[:12]}"
        parents = list(parent_artifact_ids or [])
        pinned_parents: dict[str, str] = dict(parent_digests or {})
        for pid in parents:
            if pid not in pinned_parents and pid in self.artifacts:
                pinned_parents[pid] = self.artifacts[pid]["payload_sha256"]

        pinned_target = target_digest
        if pinned_target is None and target_artifact_id and target_artifact_id in self.artifacts:
            pinned_target = self.artifacts[target_artifact_id]["payload_sha256"]

        content_sha = sha256_hex(content)
        payload = {
            "schema": ARTIFACT_SCHEMA,
            "artifact_id": aid,
            "kind": kind,
            "objective_id": objective_id,
            "title": title,
            "content": content,
            "content_sha256": content_sha,
            "verifier_name": verifier_name,
            "verification_spec": verification_spec or {},
            "parent_artifact_ids": parents,
            "parent_digests": pinned_parents,
            "target_artifact_id": target_artifact_id,
            "target_digest": pinned_target,
            "author_node_id": self.node_id,
            "author_pub": self.public_key,
            "hardware_profile": self.hardware_profile,
            "model_used": model_used,
            "license": license_id,
            "created_at": int(time.time()),
        }
        envelope = self.identity.sign_payload(payload)
        self.ingest_artifact(envelope)
        return envelope

    def publish_challenge(
        self,
        *,
        target_artifact_id: str,
        objective_id: str,
        reason: str,
        counter_evidence: dict[str, Any],
        verifier_name: str | None = None,
        verification_spec: dict[str, Any] | None = None,
        artifact_id: str | None = None,
    ) -> dict[str, Any]:
        """Permissionlessly challenge any artifact without requiring original author consent."""
        return self.publish_artifact(
            kind="CHALLENGE",
            objective_id=objective_id,
            title=f"Challenge to {target_artifact_id}",
            content={"reason": reason, "counter_evidence": counter_evidence},
            verifier_name=verifier_name,
            verification_spec=verification_spec,
            target_artifact_id=target_artifact_id,
            artifact_id=artifact_id,
        )

    def publish_correction(
        self,
        *,
        target_artifact_id: str,
        objective_id: str,
        title: str,
        corrected_content: dict[str, Any],
        verifier_name: str | None = None,
        verification_spec: dict[str, Any] | None = None,
        artifact_id: str | None = None,
    ) -> dict[str, Any]:
        """Permissionlessly publish a verifiable correction superseding a flawed artifact."""
        return self.publish_artifact(
            kind="CORRECTION",
            objective_id=objective_id,
            title=title,
            content=corrected_content,
            verifier_name=verifier_name,
            verification_spec=verification_spec,
            target_artifact_id=target_artifact_id,
            parent_artifact_ids=[],
            artifact_id=artifact_id,
        )

    def publish_reproduction(
        self,
        *,
        target_artifact_id: str,
        objective_id: str,
        reproduced: bool,
        verification_report: dict[str, Any],
        artifact_id: str | None = None,
    ) -> dict[str, Any]:
        """Publish an independent peer reproduction assertion for an existing artifact."""
        return self.publish_artifact(
            kind="REPRODUCTION",
            objective_id=objective_id,
            title=f"Independent reproduction of {target_artifact_id}",
            content={"reproduced": bool(reproduced), "verification_report": verification_report},
            target_artifact_id=target_artifact_id,
            artifact_id=artifact_id,
        )

    def _validate_envelope_structure(self, envelope: Any) -> tuple[bool, str, str]:
        """Validate size, JSON structure, schema, and required fields fail-closed."""
        if not isinstance(envelope, dict):
            return False, "REJECTED_SCHEMA", "envelope_not_dict"
        try:
            raw = canonical_bytes(envelope)
        except Exception:
            return False, "REJECTED_SCHEMA", "envelope_not_canonical_json"
        if len(raw) > MAX_ARTIFACT_BYTES:
            return False, "REJECTED_SIZE", f"artifact_exceeds_max_bytes:{len(raw)}>{MAX_ARTIFACT_BYTES}"

        payload = envelope.get("payload")
        if not isinstance(payload, dict):
            return False, "REJECTED_SCHEMA", "payload_not_dict"
        if payload.get("schema") != ARTIFACT_SCHEMA or payload.get("kind") not in VALID_ARTIFACT_KINDS:
            return False, "REJECTED_SCHEMA", "invalid_schema_or_kind"

        aid = payload.get("artifact_id")
        obj_id = payload.get("objective_id")
        content = payload.get("content")
        if not isinstance(aid, str) or not aid.strip() or len(aid) > 256:
            return False, "REJECTED_SCHEMA", "invalid_artifact_id"
        if not isinstance(obj_id, str) or not obj_id.strip() or len(obj_id) > 256:
            return False, "REJECTED_SCHEMA", "invalid_objective_id"
        if not isinstance(content, dict):
            return False, "REJECTED_SCHEMA", "content_not_dict"

        parents = payload.get("parent_artifact_ids", [])
        if not isinstance(parents, list) or len(parents) > MAX_PARENT_REFERENCES or not all(isinstance(p, str) and p.strip() for p in parents):
            return False, "REJECTED_SCHEMA", "invalid_parent_artifact_ids"

        pdigests = payload.get("parent_digests", {})
        if pdigests is not None:
            if not isinstance(pdigests, dict) or len(pdigests) > MAX_PARENT_REFERENCES or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in pdigests.items()
            ):
                return False, "REJECTED_SCHEMA", "invalid_parent_digests"

        return True, "OK", "ok"

    def ingest_artifact(self, envelope: dict[str, Any]) -> MeshIngestionResult:
        """Verify receipt integrity fail-closed, persist atomically, and recompute local standing."""
        t0 = time.perf_counter()

        # 0. Malformed input & packet size guard
        struct_ok, err_status, err_reason = self._validate_envelope_structure(envelope)
        if not struct_ok:
            self.metrics["rejected_forged_or_corrupt"] += 1
            elapsed = (time.perf_counter() - t0) * 1000.0
            self.metrics["verification_time_ms_total"] += elapsed
            aid_hint = "unknown"
            if isinstance(envelope, dict) and isinstance(envelope.get("payload"), dict):
                aid_hint = str(envelope["payload"].get("artifact_id", "unknown"))
            return MeshIngestionResult(
                artifact_id=aid_hint,
                accepted_into_mesh=False,
                receipt_status=err_status,
                validity_status="QUARANTINED",
                reason=err_reason,
                verification_time_ms=elapsed,
            )

        raw_size = len(canonical_bytes(envelope))
        self.metrics["sync_bytes_received"] += raw_size

        # 1. Provenance & Integrity check (receipt NEVER proves truth!)
        ok, reason, _ = verify_envelope(envelope)
        payload = envelope["payload"]
        aid = payload["artifact_id"]
        if not ok:
            self.metrics["rejected_forged_or_corrupt"] += 1
            elapsed = (time.perf_counter() - t0) * 1000.0
            self.metrics["verification_time_ms_total"] += elapsed
            return MeshIngestionResult(
                artifact_id=aid,
                accepted_into_mesh=False,
                receipt_status="REJECTED_CRYPTO",
                validity_status="QUARANTINED",
                reason=reason,
                verification_time_ms=elapsed,
            )

        # Verify author_pub matches envelope signer_pub (prevents attribution spoofing)
        if payload.get("author_pub") != envelope.get("signer_pub"):
            self.metrics["rejected_forged_or_corrupt"] += 1
            elapsed = (time.perf_counter() - t0) * 1000.0
            self.metrics["verification_time_ms_total"] += elapsed
            return MeshIngestionResult(
                artifact_id=aid,
                accepted_into_mesh=False,
                receipt_status="REJECTED_CRYPTO",
                validity_status="QUARANTINED",
                reason="author_pub_spoofing_detected",
                verification_time_ms=elapsed,
            )

        # Verify content SHA-256 matches content bytes
        if sha256_hex(payload["content"]) != payload.get("content_sha256"):
            self.metrics["rejected_forged_or_corrupt"] += 1
            elapsed = (time.perf_counter() - t0) * 1000.0
            self.metrics["verification_time_ms_total"] += elapsed
            return MeshIngestionResult(
                artifact_id=aid,
                accepted_into_mesh=False,
                receipt_status="REJECTED_CRYPTO",
                validity_status="QUARANTINED",
                reason="content_sha256_mismatch",
                verification_time_ms=elapsed,
            )

        # 2. Duplicate artifact_id conflict check (reject divergent content for same ID)
        if aid in self.artifacts:
            existing = self.artifacts[aid]
            if (
                existing["payload_sha256"] == envelope["payload_sha256"]
                and existing["signature"] == envelope["signature"]
            ):
                st = self.local_standing.get(aid, {})
                elapsed = (time.perf_counter() - t0) * 1000.0
                self.metrics["verification_time_ms_total"] += elapsed
                return MeshIngestionResult(
                    artifact_id=aid,
                    accepted_into_mesh=True,
                    receipt_status="RECEIPT_VALID",
                    validity_status=st.get("validity_status", "UNVERIFIED_CLAIM"),
                    reason="duplicate_identical_envelope",
                    verification_time_ms=elapsed,
                )
            self.metrics["rejected_duplicate_conflicts"] += 1
            self.metrics["rejected_forged_or_corrupt"] += 1
            elapsed = (time.perf_counter() - t0) * 1000.0
            self.metrics["verification_time_ms_total"] += elapsed
            return MeshIngestionResult(
                artifact_id=aid,
                accepted_into_mesh=False,
                receipt_status="REJECTED_DUPLICATE_ID_CONFLICT",
                validity_status="QUARANTINED",
                reason="duplicate_artifact_id_with_different_content",
                verification_time_ms=elapsed,
            )

        # 3. Persist signed envelope atomically in SQLite (survives restart / CLI invocations)
        now = time.time()
        with closing(sqlite3.connect(self.mesh_db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO mesh_artifacts
                (artifact_id, kind, objective_id, payload_sha256, content_sha256, envelope_json, ingested_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    payload["kind"],
                    payload["objective_id"],
                    envelope["payload_sha256"],
                    payload["content_sha256"],
                    json.dumps(envelope, sort_keys=True),
                    now,
                ),
            )
            conn.commit()

        self.metrics["ingested_valid_receipts"] += 1
        self.artifacts[aid] = envelope
        kind = payload["kind"]
        target_id = payload.get("target_artifact_id")
        if kind == "REPRODUCTION" and target_id:
            self.reproductions.setdefault(target_id, []).append(payload)
        elif kind == "CHALLENGE" and target_id:
            self.challenges.setdefault(target_id, []).append(payload)
        elif kind == "CORRECTION" and target_id:
            self.corrections.setdefault(target_id, []).append(payload)

        # 4. Recompute local standings deterministically (handles out-of-order parents & dependencies)
        self._recompute_all_standings()
        st = self.local_standing[aid]
        if st["validity_status"] == "QUARANTINED":
            self.metrics["quarantined_false_claims"] += 1

        elapsed = (time.perf_counter() - t0) * 1000.0
        self.metrics["verification_time_ms_total"] += elapsed
        return MeshIngestionResult(
            artifact_id=aid,
            accepted_into_mesh=True,
            receipt_status="RECEIPT_VALID",
            validity_status=st["validity_status"],
            reason=st.get("reason", "receipt_verified"),
            verification_time_ms=elapsed,
        )

    def _collect_required_parents(self, payload: dict[str, Any], approved_spec: dict[str, Any] | None) -> list[str]:
        """Collect all declared parent/upstream artifact IDs referenced by an artifact."""
        parents: list[str] = []
        seen: set[str] = set()

        def add_all(items: Any) -> None:
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, str) and item.strip() and item not in seen:
                        seen.add(item)
                        parents.append(item)

        add_all(payload.get("parent_artifact_ids"))
        add_all(payload.get("content", {}).get("inherited_artifact_ids"))
        if approved_spec and approved_spec.get("verifier_name") == "composition":
            add_all(approved_spec.get("spec", {}).get("required_upstream_ids"))
        elif payload.get("verifier_name") == "composition":
            add_all((payload.get("verification_spec") or {}).get("required_upstream_ids"))
        return parents

    def _evaluate_dependencies(
        self,
        payload: dict[str, Any],
        approved_spec: dict[str, Any] | None,
        standings: dict[str, dict[str, Any]],
    ) -> tuple[bool, str, list[str]]:
        """Verify every referenced parent exists locally, matches pinned digest, and is VERIFIED_REPRODUCED."""
        req_parents = self._collect_required_parents(payload, approved_spec)
        if not req_parents:
            return True, "OK", []

        pinned = payload.get("parent_digests") or {}
        missing_or_unverified: list[str] = []
        invalidated: list[str] = []
        digest_mismatches: list[str] = []
        unpinned: list[str] = []

        for pid in req_parents:
            if pid not in self.artifacts:
                missing_or_unverified.append(pid)
                continue
            parent_env = self.artifacts[pid]
            if pid not in pinned:
                unpinned.append(pid)
                continue
            if pinned[pid] != parent_env["payload_sha256"]:
                digest_mismatches.append(pid)
                continue
            if pid in self.withdrawn_ids:
                invalidated.append(pid)
                continue
            pst = standings.get(pid, {})
            p_val = pst.get("validity_status")
            if p_val == "VERIFIED_REPRODUCED":
                continue
            if p_val in ("QUARANTINED", "REFUTED", "WITHDRAWN", "SUPERSEDED"):
                invalidated.append(pid)
            else:
                missing_or_unverified.append(pid)

        if digest_mismatches:
            return False, "PARENT_DIGEST_MISMATCH", digest_mismatches
        if invalidated:
            return False, "INVALIDATED_PARENT", invalidated
        if missing_or_unverified or unpinned:
            return False, "MISSING_OR_UNVERIFIED_PARENTS", missing_or_unverified + unpinned
        return True, "OK", []

    def _evaluate_deterministic(
        self,
        payload: dict[str, Any],
        approved_spec: dict[str, Any] | None,
    ) -> tuple[VerificationResult | None, str, str]:
        """Run deterministic verification strictly against receiver-approved specs.

        Returns `(verif_result, mode, reason)`:
          - mode == "APPROVED_PASS" -> verified against receiver-approved spec
          - mode == "APPROVED_FAIL" -> falsified against receiver-approved spec
          - mode == "SELF_CONTRADICT" -> failed even author's own spec / invalid tolerance
          - mode == "UNAPPROVED" -> no receiver-approved spec; cannot auto-verify
        """
        author_vname = payload.get("verifier_name")
        author_spec = payload.get("verification_spec") or {}

        if approved_spec is not None:
            app_vname = approved_spec["verifier_name"]
            app_spec = approved_spec["spec"]
            if author_vname is not None and author_vname != app_vname:
                return (
                    VerificationResult(
                        verifier_id=f"spec_binding:{app_vname}",
                        verified=False,
                        score=0.0,
                        reason=f"verifier_mismatch:author={author_vname},approved={app_vname}",
                        metrics={},
                    ),
                    "APPROVED_FAIL",
                    f"verifier_mismatch:author={author_vname},approved={app_vname}",
                )
            res = run_verifier(app_vname, payload["content"], app_spec)
            if res.verified:
                return res, "APPROVED_PASS", res.reason
            return res, "APPROVED_FAIL", res.reason

        # No receiver-approved spec exists for this objective.
        # NEVER grant VERIFIED_REPRODUCED from an author-supplied spec!
        # Still check if author supplied a verifier that fails or has invalid tolerance.
        if author_vname:
            res = run_verifier(author_vname, payload["content"], author_spec)
            if not res.verified:
                return res, "SELF_CONTRADICT", res.reason
            return None, "UNAPPROVED", "no_receiver_approved_objective_spec"

        return None, "UNAPPROVED", "no_receiver_approved_objective_spec"

    def _validate_target_binding(self, payload: dict[str, Any]) -> tuple[bool, str]:
        """Verify target_artifact_id exists, matches target_digest if pinned, and matches objective_id."""
        target_id = payload.get("target_artifact_id")
        if not target_id or target_id not in self.artifacts:
            return False, "target_artifact_missing"
        target_env = self.artifacts[target_id]
        target_digest = payload.get("target_digest")
        if target_digest != target_env["payload_sha256"]:
            return False, "target_digest_mismatch"
        if target_env["payload"].get("objective_id") != payload.get("objective_id"):
            return False, "target_objective_mismatch"
        return True, "ok"

    def _recompute_all_standings(self) -> None:
        """Deterministically recompute local standing for every persisted artifact (fixed-point over DAG)."""
        standings: dict[str, dict[str, Any]] = {}
        self.quarantined_ids = set()

        # Pass 1: Initial deterministic evaluation of all primary & correction artifacts
        det_cache: dict[str, tuple[VerificationResult | None, str, str]] = {}
        for aid, env in self.artifacts.items():
            payload = env["payload"]
            kind = payload["kind"]
            obj_id = payload["objective_id"]
            approved = self.objective_specs.get(obj_id)

            if kind in ("REPRODUCTION", "CHALLENGE"):
                standings[aid] = {
                    "artifact_id": aid,
                    "kind": kind,
                    "objective_id": obj_id,
                    "receipt_status": "RECEIPT_VALID",
                    "validity_status": "RECORDED_ASSERTION",
                    "reason": "peer_assertion_recorded_not_truth",
                    "target_artifact_id": payload.get("target_artifact_id"),
                    "author_node_id": payload["author_node_id"],
                    "author_pub": payload["author_pub"],
                }
                continue

            det_res, det_mode, det_reason = self._evaluate_deterministic(payload, approved)
            det_cache[aid] = (det_res, det_mode, det_reason)

            if aid in self.withdrawn_ids:
                val = "WITHDRAWN"
                reason = f"withdrawn:{self.withdrawn_ids[aid]}"
            elif det_mode in ("APPROVED_FAIL", "SELF_CONTRADICT"):
                val = "QUARANTINED"
                reason = det_reason
            elif kind == "CORRECTION":
                target_ok, target_reason = self._validate_target_binding(payload)
                if not target_ok:
                    val = "UNVERIFIED_CLAIM"
                    reason = target_reason
                elif det_mode == "APPROVED_PASS":
                    val = "VERIFIED_REPRODUCED"
                    reason = det_reason
                else:
                    val = "UNVERIFIED_CLAIM"
                    reason = det_reason
            elif det_mode == "APPROVED_PASS":
                val = "VERIFIED_REPRODUCED"
                reason = det_reason
            else:
                val = "UNVERIFIED_CLAIM"
                reason = det_reason

            if val == "VERIFIED_REPRODUCED" and self._collect_required_parents(payload, approved):
                val = "UNVERIFIED_CLAIM"
                reason = "awaiting_grounded_dependencies"

            standings[aid] = {
                "artifact_id": aid,
                "kind": kind,
                "objective_id": obj_id,
                "receipt_status": "RECEIPT_VALID",
                "validity_status": val,
                "reason": reason,
                "deterministic_verification": det_res.to_dict() if det_res else None,
                "approved_spec_sha256": approved["spec_sha256"] if approved else None,
                "author_node_id": payload["author_node_id"],
                "author_pub": payload["author_pub"],
                "license": payload.get("license", "CC-BY-4.0"),
                "parent_artifact_ids": payload.get("parent_artifact_ids", []),
                "target_artifact_id": payload.get("target_artifact_id"),
                "open_challenges": [],
                "peer_reproductions": {"positive_peers": 0, "negative_peers": 0},
            }

        # Pass 2: Fixed-point propagation for dependencies, verified corrections, challenges, and peer assertions
        max_iters = max(4, len(self.artifacts) + 2)
        for _ in range(max_iters):
            changed = False
            for aid, env in self.artifacts.items():
                payload = env["payload"]
                kind = payload["kind"]
                if kind in ("REPRODUCTION", "CHALLENGE"):
                    continue
                st = standings[aid]
                prev_val = st["validity_status"]
                if aid in self.withdrawn_ids:
                    st["validity_status"] = "WITHDRAWN"
                    st["reason"] = f"withdrawn:{self.withdrawn_ids[aid]}"
                    continue

                det_res, det_mode, det_reason = det_cache[aid]
                if det_mode in ("APPROVED_FAIL", "SELF_CONTRADICT"):
                    # If a receiver-verified CORRECTION explicitly targets this flawed artifact,
                    # record SUPERSEDED pointing to the verified correction; otherwise QUARANTINED.
                    sup_cid = None
                    for corr in self.corrections.get(aid, []):
                        cid = corr["artifact_id"]
                        if standings.get(cid, {}).get("validity_status") == "VERIFIED_REPRODUCED":
                            tok, _ = self._validate_target_binding(corr)
                            if tok:
                                sup_cid = cid
                                break
                    if sup_cid is not None:
                        st["validity_status"] = "SUPERSEDED"
                        st["reason"] = f"superseded_by:{sup_cid}"
                        st["superseded_by"] = sup_cid
                    else:
                        st["validity_status"] = "QUARANTINED"
                        st["reason"] = det_reason
                    if st["validity_status"] != prev_val:
                        changed = True
                    continue

                approved = self.objective_specs.get(payload["objective_id"])

                # Dependency verification (M5): every parent must be locally VERIFIED_REPRODUCED
                dep_ok, dep_status, bad_parents = self._evaluate_dependencies(payload, approved, standings)
                st["dependency_status"] = dep_status
                if bad_parents:
                    st["bad_parents"] = bad_parents
                else:
                    st.pop("bad_parents", None)

                if not dep_ok:
                    if dep_status == "PARENT_DIGEST_MISMATCH":
                        st["validity_status"] = "QUARANTINED"
                        st["reason"] = f"parent_digest_mismatch:{bad_parents}"
                    elif dep_status == "INVALIDATED_PARENT":
                        st["validity_status"] = "CONTESTED"
                        st["reason"] = f"invalidated_parent:{bad_parents}"
                    else:
                        st["validity_status"] = "UNVERIFIED_CLAIM"
                        st["reason"] = f"missing_or_unverified_parents:{bad_parents}"
                    if st["validity_status"] != prev_val:
                        changed = True
                    continue

                # Base validity when dependencies are satisfied
                if kind == "CORRECTION":
                    target_ok, target_reason = self._validate_target_binding(payload)
                    if not target_ok:
                        new_val = "UNVERIFIED_CLAIM"
                        new_reason = target_reason
                    elif det_mode == "APPROVED_PASS":
                        new_val = "VERIFIED_REPRODUCED"
                        new_reason = det_reason
                    else:
                        new_val = "UNVERIFIED_CLAIM"
                        new_reason = det_reason
                elif det_mode == "APPROVED_PASS":
                    new_val = "VERIFIED_REPRODUCED"
                    new_reason = det_reason
                else:
                    new_val = "UNVERIFIED_CLAIM"
                    new_reason = det_reason

                # Record peer reproductions (M1: NEVER promote UNVERIFIED_CLAIM to VERIFIED_REPRODUCED!)
                repros = [
                    r for r in self.reproductions.get(aid, [])
                    if r["author_pub"] != payload["author_pub"]
                ]
                pos_peers = len({r["author_pub"] for r in repros if r["content"].get("reproduced")})
                neg_peers = len({r["author_pub"] for r in repros if not r["content"].get("reproduced")})
                st["peer_reproductions"] = {"positive_peers": pos_peers, "negative_peers": neg_peers}

                # Check verified corrections targeting this artifact (M2)
                superseded_by = None
                for corr in self.corrections.get(aid, []):
                    cid = corr["artifact_id"]
                    if standings.get(cid, {}).get("validity_status") == "VERIFIED_REPRODUCED":
                        target_ok, _ = self._validate_target_binding(corr)
                        if target_ok:
                            superseded_by = cid
                            break

                # Record challenges (M2: unsupported challenge NEVER marks REFUTED!)
                valid_challenges: list[dict[str, Any]] = []
                det_falsified_by = None
                for ch in self.challenges.get(aid, []):
                    ch_target_ok, _ = self._validate_target_binding(ch)
                    if not ch_target_ok:
                        continue
                    valid_challenges.append({
                        "challenge_id": ch["artifact_id"],
                        "author_node_id": ch["author_node_id"],
                        "reason": ch["content"].get("reason", ""),
                    })
                    # Only mark REFUTED if the receiver deterministically confirms
                    # the target fails its receiver-approved spec.
                    if approved is not None:
                        recheck = run_verifier(approved["verifier_name"], payload["content"], approved["spec"])
                        if not recheck.verified:
                            det_falsified_by = ch["artifact_id"]

                st["open_challenges"] = valid_challenges

                if superseded_by is not None and det_mode != "APPROVED_PASS":
                    new_val = "SUPERSEDED"
                    new_reason = f"superseded_by:{superseded_by}"
                    st["superseded_by"] = superseded_by
                elif det_falsified_by is not None:
                    new_val = "REFUTED"
                    new_reason = f"deterministically_refuted_by:{det_falsified_by}"
                elif valid_challenges and new_val == "UNVERIFIED_CLAIM":
                    # Unsupported challenge on unverified claim records CONTESTED (never REFUTED)
                    new_val = "CONTESTED"
                    new_reason = "challenged_unverified_claim"
                elif neg_peers > 0 and pos_peers == 0 and new_val == "UNVERIFIED_CLAIM":
                    new_val = "CONTESTED"
                    new_reason = "negative_peer_reproduction"

                st["validity_status"] = new_val
                st["reason"] = new_reason
                if new_val != prev_val:
                    changed = True
            if not changed:
                break

        # Finalize quarantine set and sync RecallLedger
        for aid, st in standings.items():
            val = st["validity_status"]
            if val == "QUARANTINED":
                self.quarantined_ids.add(aid)
            if st["kind"] in PRIMARY_KNOWLEDGE_KINDS or st["kind"] == "CORRECTION":
                recall_state = {
                    "VERIFIED_REPRODUCED": "VALID",
                    "QUARANTINED": "REFUTED",
                    "REFUTED": "REFUTED",
                    "SUPERSEDED": "SUPERSEDED",
                    "WITHDRAWN": "REVOKED",
                    "CONTESTED": "CHALLENGED",
                    "UNVERIFIED_CLAIM": "CHALLENGED",
                }.get(val, "CHALLENGED")
                env = self.artifacts[aid]
                self.recall.register_source(
                    aid,
                    digest=env["payload"]["content_sha256"],
                    state=recall_state,
                    reason=st.get("reason", "recomputed"),
                    epoch_id=self.authority.active_epoch_id,
                )
                parents = env["payload"].get("parent_artifact_ids") or []
                if parents:
                    self.recall.register_claim(aid, support_sets=[parents])

        self.local_standing = standings

    def inherit_verified_artifacts(self, objective_id: str) -> list[dict[str, Any]]:
        """Return all locally verified artifacts for an objective so work is never repeated."""
        inherited: list[dict[str, Any]] = []
        for aid, env in self.artifacts.items():
            p = env["payload"]
            if p.get("objective_id") != objective_id:
                continue
            st = self.local_standing.get(aid, {})
            if st.get("validity_status") == "VERIFIED_REPRODUCED" and p["kind"] in ("CLAIM", "EXPERIMENT", "PROOF", "CORRECTION"):
                inherited.append(p)
        return inherited

    def export_mesh_bundle(self, path: str | Path | None = None) -> dict[str, Any]:
        """Export all locally held signed artifacts for asynchronous peer exchange."""
        bundle = {
            "schema": "openline.ifs.mesh-bundle.v1",
            "sender_node_id": self.node_id,
            "sender_pub": self.public_key,
            "exported_at": int(time.time()),
            "artifacts": list(self.artifacts.values()),
        }
        if path is not None:
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        return bundle

    def sync_from_bundle(self, bundle: dict[str, Any]) -> list[MeshIngestionResult]:
        """Asynchronously ingest artifacts from another node's exported mesh bundle."""
        if not isinstance(bundle, dict) or not isinstance(bundle.get("artifacts"), list):
            return []
        results: list[MeshIngestionResult] = []
        for env in bundle.get("artifacts", []):
            aid = env.get("payload", {}).get("artifact_id") if isinstance(env, dict) and isinstance(env.get("payload"), dict) else None
            if aid and aid in self.artifacts:
                # Only skip if the incoming envelope is byte-for-byte identical;
                # conflicting digests for the same artifact_id MUST be routed to ingest_artifact!
                if isinstance(env, dict) and env.get("payload_sha256") == self.artifacts[aid].get("payload_sha256"):
                    continue
            res = self.ingest_artifact(env)
            if res.accepted_into_mesh and res.validity_status == "VERIFIED_REPRODUCED":
                self.metrics["inherited_without_rework"] += 1
            results.append(res)
        return results

    def sync_from_peer(self, peer: SovereignResearchNode) -> list[MeshIngestionResult]:
        """Direct peer-to-peer asynchronous sync."""
        return self.sync_from_bundle(peer.export_mesh_bundle())
