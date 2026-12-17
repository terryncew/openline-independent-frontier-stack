"""Local-first Living Project state store, atomic checkpoints, and portable bundles.

Guarantees:
- All accepted research knowledge, receipts, and workflow checkpoints are stored
  in local SQLite (WAL mode) with hash-chained OpenLine receipts.
- Interruption or crash recovery: interrupted workflows resume cleanly from the
  last committed step without repeating completed, verified steps.
- Model independence: exported portable bundles bind canonical state bytes to an
  Ed25519 receipt and can be verified and imported into any new machine or model.
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any

from .crypto import (
    ReceiptVerificationError,
    SovereignIdentity,
    build_receipt,
    canonical_bytes,
    sha256_hex,
    verify_envelope,
)


class ResearchStore:
    """Local-first SQLite research state store with signed receipts and checkpoints."""

    def __init__(self, state_dir: str | Path, identity: SovereignIdentity | None = None) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.identity_path = self.state_dir / "node_identity.json"
        if identity is not None:
            self.identity = identity
            if not self.identity_path.exists():
                self.identity.save(self.identity_path)
        elif self.identity_path.exists():
            self.identity = SovereignIdentity.load(self.identity_path)
        else:
            self.identity = SovereignIdentity.generate()
            self.identity.save(self.identity_path)

        self.db_path = self.state_dir / "research_state.sqlite"
        self._init_db()

    def _init_db(self) -> None:
        with closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    project_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    active_model TEXT NOT NULL,
                    epoch_id TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    state_json TEXT NOT NULL,
                    state_sha256 TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS receipt_chain (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    receipt_id TEXT NOT NULL UNIQUE,
                    operation TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    prev_receipt_sha256 TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS workflow_checkpoints (
                    workflow_id TEXT NOT NULL,
                    step_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('PENDING', 'COMPLETED', 'FAILED')),
                    result_json TEXT NOT NULL,
                    result_sha256 TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (workflow_id, step_id)
                );
                CREATE TABLE IF NOT EXISTS verified_knowledge (
                    artifact_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content_json TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    verification_json TEXT NOT NULL,
                    standing TEXT NOT NULL DEFAULT 'VALID',
                    author_node_id TEXT NOT NULL,
                    author_pub TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )
            conn.commit()

    def _last_receipt_sha_locked(self, conn: sqlite3.Connection) -> str:
        row = conn.execute(
            "SELECT payload_sha256 FROM receipt_chain ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return str(row[0]) if row else "GENESIS"

    def _append_receipt_locked(
        self,
        conn: sqlite3.Connection,
        *,
        operation: str,
        status: str,
        subject_id: str,
        content_sha256: str,
        epoch_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        prev_sha = self._last_receipt_sha_locked(conn)
        rcpt = build_receipt(
            self.identity,
            operation=operation,
            status=status,
            subject_id=subject_id,
            content_sha256=content_sha256,
            epoch_id=epoch_id,
            prev_receipt_sha256=prev_sha,
            metadata=metadata,
        )
        conn.execute(
            """
            INSERT INTO receipt_chain
            (receipt_id, operation, subject_id, payload_sha256, prev_receipt_sha256, receipt_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rcpt["payload"]["receipt_id"],
                operation,
                subject_id,
                rcpt["payload_sha256"],
                prev_sha,
                json.dumps(rcpt),
                time.time(),
            ),
        )
        return rcpt

    def create_project(
        self,
        *,
        title: str,
        objective: str,
        active_model: str = "local-deterministic",
        epoch_id: str = "epoch-0001",
        project_id: str | None = None,
    ) -> dict[str, Any]:
        pid = project_id or f"proj-{uuid.uuid4().hex[:10]}"
        state = {
            "project_id": pid,
            "title": title,
            "objective": objective,
            "active_model": active_model,
            "epoch_id": epoch_id,
            "accepted_artifacts": [],
            "model_history": [{"model": active_model, "epoch_id": epoch_id, "at": int(time.time())}],
        }
        state_bytes = canonical_bytes(state)
        state_sha = sha256_hex(state_bytes)
        now = time.time()

        with closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            rcpt = self._append_receipt_locked(
                conn,
                operation="create_project",
                status="ACCEPTED",
                subject_id=pid,
                content_sha256=state_sha,
                epoch_id=epoch_id,
                metadata={"title": title, "active_model": active_model},
            )
            conn.execute(
                """
                INSERT INTO projects
                (project_id, title, objective, active_model, epoch_id, version, state_json, state_sha256, receipt_json, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (pid, title, objective, active_model, epoch_id, state_bytes.decode("utf-8"), state_sha, json.dumps(rcpt), now),
            )
            conn.commit()
        return self.get_project(pid)

    def get_project(self, project_id: str) -> dict[str, Any]:
        with closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:
            row = conn.execute(
                """
                SELECT project_id, title, objective, active_model, epoch_id, version,
                       state_json, state_sha256, receipt_json, updated_at
                FROM projects WHERE project_id = ?
                """,
                (project_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Project not found: {project_id}")
            return {
                "project_id": row[0],
                "title": row[1],
                "objective": row[2],
                "active_model": row[3],
                "epoch_id": row[4],
                "version": row[5],
                "state": json.loads(row[6]),
                "state_canonical_json": row[6],
                "state_sha256": row[7],
                "receipt": json.loads(row[8]),
                "updated_at": row[9],
                "node_id": self.identity.node_id,
                "node_public_key": self.identity.public_hex,
            }

    def record_verified_artifact(
        self,
        *,
        project_id: str,
        artifact_id: str,
        kind: str,
        title: str,
        content: dict[str, Any],
        verification: dict[str, Any],
        epoch_id: str,
        author_node_id: str | None = None,
        author_pub: str | None = None,
    ) -> dict[str, Any]:
        """Persist a verified research artifact and bind it into the project state."""
        content_bytes = canonical_bytes(content)
        content_sha = sha256_hex(content_bytes)
        now = time.time()

        with closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            prow = conn.execute(
                "SELECT version, state_json FROM projects WHERE project_id = ?",
                (project_id,),
            ).fetchone()
            if prow is None:
                raise KeyError(f"Project not found: {project_id}")
            version = int(prow[0]) + 1
            state = json.loads(prow[1])
            if artifact_id not in state["accepted_artifacts"]:
                state["accepted_artifacts"].append(artifact_id)
            state_bytes = canonical_bytes(state)
            state_sha = sha256_hex(state_bytes)

            art_rcpt = self._append_receipt_locked(
                conn,
                operation="accept_verified_artifact",
                status="VERIFIED_ACCEPTED" if verification.get("verified") else "UNVERIFIED_RECORDED",
                subject_id=artifact_id,
                content_sha256=content_sha,
                epoch_id=epoch_id,
                metadata={"project_id": project_id, "kind": kind, "verified": bool(verification.get("verified"))},
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO verified_knowledge
                (artifact_id, project_id, kind, title, content_json, content_sha256,
                 verification_json, standing, author_node_id, author_pub, receipt_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'VALID', ?, ?, ?, ?)
                """,
                (
                    artifact_id,
                    project_id,
                    kind,
                    title,
                    content_bytes.decode("utf-8"),
                    content_sha,
                    json.dumps(verification),
                    author_node_id or self.identity.node_id,
                    author_pub or self.identity.public_hex,
                    json.dumps(art_rcpt),
                    now,
                ),
            )
            proj_rcpt = self._append_receipt_locked(
                conn,
                operation="update_project_state",
                status="ACCEPTED",
                subject_id=project_id,
                content_sha256=state_sha,
                epoch_id=epoch_id,
                metadata={"version": version, "added_artifact": artifact_id},
            )
            conn.execute(
                """
                UPDATE projects
                SET version = ?, state_json = ?, state_sha256 = ?, receipt_json = ?, updated_at = ?
                WHERE project_id = ?
                """,
                (version, state_bytes.decode("utf-8"), state_sha, json.dumps(proj_rcpt), now, project_id),
            )
            conn.commit()
        return art_rcpt

    def update_project_model(self, *, project_id: str, new_model: str, new_epoch_id: str) -> dict[str, Any]:
        """Record verified model replacement while preserving all accepted artifacts."""
        now = time.time()
        with closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT version, state_json FROM projects WHERE project_id = ?",
                (project_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Project not found: {project_id}")
            version = int(row[0]) + 1
            state = json.loads(row[1])
            old_model = state["active_model"]
            state["active_model"] = new_model
            state["epoch_id"] = new_epoch_id
            state["model_history"].append({"model": new_model, "epoch_id": new_epoch_id, "at": int(now)})
            state_bytes = canonical_bytes(state)
            state_sha = sha256_hex(state_bytes)
            rcpt = self._append_receipt_locked(
                conn,
                operation="replace_model",
                status="MODEL_REPLACED",
                subject_id=project_id,
                content_sha256=state_sha,
                epoch_id=new_epoch_id,
                metadata={"old_model": old_model, "new_model": new_model, "version": version},
            )
            conn.execute(
                """
                UPDATE projects
                SET active_model = ?, epoch_id = ?, version = ?, state_json = ?, state_sha256 = ?,
                    receipt_json = ?, updated_at = ?
                WHERE project_id = ?
                """,
                (new_model, new_epoch_id, version, state_bytes.decode("utf-8"), state_sha, json.dumps(rcpt), now, project_id),
            )
            conn.commit()
        return self.get_project(project_id)

    def save_checkpoint(
        self,
        *,
        workflow_id: str,
        step_id: str,
        status: str,
        result: dict[str, Any],
        model_id: str,
    ) -> str:
        raw = canonical_bytes(result)
        digest = sha256_hex(raw)
        with closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT OR REPLACE INTO workflow_checkpoints
                (workflow_id, step_id, status, result_json, result_sha256, model_id, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (workflow_id, step_id, status, raw.decode("utf-8"), digest, model_id, time.time()),
            )
            conn.commit()
        return digest

    def load_completed_checkpoints(self, workflow_id: str) -> dict[str, dict[str, Any]]:
        """Recover all committed COMPLETED steps for an interrupted workflow."""
        with closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:
            rows = conn.execute(
                """
                SELECT step_id, result_json, result_sha256, model_id
                FROM workflow_checkpoints
                WHERE workflow_id = ? AND status = 'COMPLETED'
                ORDER BY step_id
                """,
                (workflow_id,),
            ).fetchall()
        recovered: dict[str, dict[str, Any]] = {}
        for step_id, rjson, rsha, mid in rows:
            if sha256_hex(rjson.encode("utf-8")) != rsha:
                raise ReceiptVerificationError(f"corrupt_checkpoint_digest:{workflow_id}:{step_id}")
            recovered[step_id] = {"result": json.loads(rjson), "sha256": rsha, "model_id": mid}
        return recovered

    def list_artifacts(self, project_id: str) -> list[dict[str, Any]]:
        with closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:
            rows = conn.execute(
                """
                SELECT artifact_id, kind, title, content_json, content_sha256,
                       verification_json, standing, author_node_id, author_pub, receipt_json
                FROM verified_knowledge
                WHERE project_id = ?
                ORDER BY created_at ASC
                """,
                (project_id,),
            ).fetchall()
        return [
            {
                "artifact_id": r[0],
                "kind": r[1],
                "title": r[2],
                "content": json.loads(r[3]),
                "content_sha256": r[4],
                "verification": json.loads(r[5]),
                "standing": r[6],
                "author_node_id": r[7],
                "author_pub": r[8],
                "receipt": json.loads(r[9]),
            }
            for r in rows
        ]

    def export_portable_bundle(self, project_id: str) -> dict[str, Any]:
        """Export a self-contained, Ed25519-signed portable Living Project bundle."""
        proj = self.get_project(project_id)
        artifacts = self.list_artifacts(project_id)
        bundle_body = {
            "schema": "openline.ifs.portable-bundle.v1",
            "project": {
                "project_id": proj["project_id"],
                "title": proj["title"],
                "objective": proj["objective"],
                "version": proj["version"],
                "state": proj["state"],
                "state_sha256": proj["state_sha256"],
            },
            "artifacts": artifacts,
            "exported_at": int(time.time()),
            "source_node_id": self.identity.node_id,
            "source_public_key": self.identity.public_hex,
        }
        return self.identity.sign_payload(bundle_body)

    def import_portable_bundle(self, bundle_envelope: dict[str, Any], *, expected_pub: str | None = None) -> str:
        """Verify and import a signed portable bundle into this local store."""
        ok, reason, _ = verify_envelope(bundle_envelope, expected_pub=expected_pub)
        if not ok:
            raise ReceiptVerificationError(f"bundle_verification_failed:{reason}")
        body = bundle_envelope["payload"]
        if body.get("schema") != "openline.ifs.portable-bundle.v1":
            raise ReceiptVerificationError("unexpected_bundle_schema")

        proj_info = body["project"]
        state = proj_info["state"]
        computed_sha = sha256_hex(canonical_bytes(state))
        if computed_sha != proj_info["state_sha256"]:
            raise ReceiptVerificationError("bundle_state_sha256_mismatch")

        pid = proj_info["project_id"]
        self.create_project(
            project_id=pid,
            title=proj_info["title"],
            objective=proj_info["objective"],
            active_model=state.get("active_model", "imported"),
            epoch_id=f"imported-{uuid.uuid4().hex[:8]}",
        )
        for art in body.get("artifacts", []):
            if sha256_hex(canonical_bytes(art["content"])) != art["content_sha256"]:
                raise ReceiptVerificationError(f"artifact_digest_mismatch:{art['artifact_id']}")
            self.record_verified_artifact(
                project_id=pid,
                artifact_id=art["artifact_id"],
                kind=art["kind"],
                title=art["title"],
                content=art["content"],
                verification=art["verification"],
                epoch_id=f"imported-{uuid.uuid4().hex[:8]}",
                author_node_id=art.get("author_node_id"),
                author_pub=art.get("author_pub"),
            )
        return pid
