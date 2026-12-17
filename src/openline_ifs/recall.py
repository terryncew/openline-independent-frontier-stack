"""Evidence-derived standing and selective premise withdrawal (RecallLedger).

Implements public OpenLine standing semantics:
- Every knowledge claim/artifact declares its supporting dependency sets
  (disjunctive normal form: a claim holds if at least one support set has
  all dependencies in `VALID` standing).
- When a premise is challenged, refuted, or revoked, only conclusions whose
  support sets all lose validity are selectively recalled (`RECALLED`),
  leaving unrelated or independently supported conclusions intact.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .crypto import SovereignIdentity, build_receipt, sha256_hex

VALID_SOURCE_STATES = ("VALID", "CHALLENGED", "REFUTED", "REVOKED", "SUPERSEDED", "EXPIRED")


@dataclass(frozen=True)
class ClaimStanding:
    claim_id: str
    status: str  # VALID, RECALLED, CONTESTED
    invalid_dependencies: tuple[str, ...]
    active_support_sets: int


class RecallLedger:
    """Local SQLite-backed evidence standing & selective recall ledger."""

    def __init__(self, db_path: str | Path, identity: SovereignIdentity) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.identity = identity
        self._init_db()

    def _init_db(self) -> None:
        with closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS evidence_sources (
                    source_id TEXT PRIMARY KEY,
                    revision INTEGER NOT NULL,
                    digest TEXT NOT NULL,
                    state TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS derived_claims (
                    claim_id TEXT PRIMARY KEY,
                    support_sets_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS claim_dependencies (
                    source_id TEXT NOT NULL,
                    claim_id TEXT NOT NULL,
                    PRIMARY KEY (source_id, claim_id)
                );
                CREATE TABLE IF NOT EXISTS recall_receipts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    subject_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    receipt_json TEXT NOT NULL
                );
                """
            )
            conn.commit()

    def register_source(
        self,
        source_id: str,
        *,
        digest: str,
        state: str = "VALID",
        reason: str = "",
        epoch_id: str = "epoch-local",
    ) -> dict[str, Any]:
        if state not in VALID_SOURCE_STATES:
            raise ValueError(f"Invalid source state: {state}")
        now = time.time()
        with closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT revision FROM evidence_sources WHERE source_id = ?", (source_id,)
            ).fetchone()
            rev = 1 if row is None else int(row[0]) + 1
            conn.execute(
                """
                INSERT OR REPLACE INTO evidence_sources
                (source_id, revision, digest, state, reason, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (source_id, rev, digest, state, reason, now),
            )
            rcpt = build_receipt(
                self.identity,
                operation="register_source",
                status=state,
                subject_id=source_id,
                content_sha256=digest,
                epoch_id=epoch_id,
                metadata={"revision": rev, "reason": reason},
            )
            conn.execute(
                "INSERT INTO recall_receipts (subject_id, operation, receipt_json) VALUES (?, ?, ?)",
                (source_id, "register_source", json.dumps(rcpt)),
            )
            conn.commit()
        return rcpt

    def register_claim(
        self,
        claim_id: str,
        *,
        support_sets: list[list[str]],
    ) -> ClaimStanding:
        """Register a derived claim with one or more conjunctive support sets."""
        if not support_sets or any(not s for s in support_sets):
            raise ValueError("support_sets must be a non-empty list of non-empty source_id lists")
        now = time.time()
        normalized = [sorted(set(s)) for s in support_sets]
        with closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            standing = self._compute_standing_locked(conn, claim_id, normalized)
            conn.execute(
                """
                INSERT OR REPLACE INTO derived_claims
                (claim_id, support_sets_json, status, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                (claim_id, json.dumps(normalized), standing.status, now),
            )
            conn.execute("DELETE FROM claim_dependencies WHERE claim_id = ?", (claim_id,))
            for s in normalized:
                for src in s:
                    conn.execute(
                        "INSERT OR IGNORE INTO claim_dependencies (source_id, claim_id) VALUES (?, ?)",
                        (src, claim_id),
                    )
            conn.commit()
        return standing

    def _compute_standing_locked(
        self,
        conn: sqlite3.Connection,
        claim_id: str,
        support_sets: list[list[str]],
    ) -> ClaimStanding:
        all_sources = sorted({src for s in support_sets for src in s})
        placeholders = ",".join("?" for _ in all_sources)
        rows = conn.execute(
            f"SELECT source_id, state FROM evidence_sources WHERE source_id IN ({placeholders})",
            all_sources,
        ).fetchall()
        states = {r[0]: r[1] for r in rows}

        active_sets = 0
        contested_sets = 0
        invalid_deps: set[str] = set()

        for s in support_sets:
            s_states = [states.get(src, "MISSING") for src in s]
            if all(st == "VALID" for st in s_states):
                active_sets += 1
            elif all(st in ("VALID", "CHALLENGED") for st in s_states):
                contested_sets += 1
                for src, st in zip(s, s_states):
                    if st != "VALID":
                        invalid_deps.add(src)
            else:
                for src, st in zip(s, s_states):
                    if st != "VALID":
                        invalid_deps.add(src)

        if active_sets > 0:
            status = "VALID"
        elif contested_sets > 0:
            status = "CONTESTED"
        else:
            status = "RECALLED"

        return ClaimStanding(
            claim_id=claim_id,
            status=status,
            invalid_dependencies=tuple(sorted(invalid_deps)),
            active_support_sets=active_sets,
        )

    def update_source_state(
        self,
        source_id: str,
        *,
        new_state: str,
        reason: str = "",
        epoch_id: str = "epoch-local",
    ) -> list[ClaimStanding]:
        """Advance a source's standing and propagate selective recall to dependent claims."""
        if new_state not in VALID_SOURCE_STATES:
            raise ValueError(f"Invalid source state: {new_state}")
        now = time.time()
        impacted: list[ClaimStanding] = []

        with closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT revision, digest FROM evidence_sources WHERE source_id = ?", (source_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown source_id: {source_id}")
            rev, digest = int(row[0]) + 1, str(row[1])
            conn.execute(
                """
                UPDATE evidence_sources
                SET revision = ?, state = ?, reason = ?, updated_at = ?
                WHERE source_id = ?
                """,
                (rev, new_state, reason, now, source_id),
            )
            rcpt = build_receipt(
                self.identity,
                operation="update_source_state",
                status=new_state,
                subject_id=source_id,
                content_sha256=digest,
                epoch_id=epoch_id,
                metadata={"revision": rev, "reason": reason},
            )
            conn.execute(
                "INSERT INTO recall_receipts (subject_id, operation, receipt_json) VALUES (?, ?, ?)",
                (source_id, "update_source_state", json.dumps(rcpt)),
            )

            # Transitive propagation across dependent claims (handles chains where a claim is also a source)
            queue = [source_id]
            visited_claims: set[str] = set()
            while queue:
                current_src = queue.pop(0)
                dep_rows = conn.execute(
                    "SELECT claim_id FROM claim_dependencies WHERE source_id = ?",
                    (current_src,),
                ).fetchall()
                for (cid,) in dep_rows:
                    if cid in visited_claims:
                        continue
                    visited_claims.add(cid)
                    crow = conn.execute(
                        "SELECT support_sets_json FROM derived_claims WHERE claim_id = ?",
                        (cid,),
                    ).fetchone()
                    if crow is None:
                        continue
                    support_sets = json.loads(crow[0])
                    standing = self._compute_standing_locked(conn, cid, support_sets)
                    conn.execute(
                        "UPDATE derived_claims SET status = ?, updated_at = ? WHERE claim_id = ?",
                        (standing.status, now, cid),
                    )
                    impacted.append(standing)
                    # If this derived claim is itself registered as an upstream source for deeper claims:
                    upstream_row = conn.execute(
                        "SELECT revision FROM evidence_sources WHERE source_id = ?", (cid,)
                    ).fetchone()
                    if upstream_row is not None:
                        mapped_state = "VALID" if standing.status == "VALID" else (
                            "CHALLENGED" if standing.status == "CONTESTED" else "REVOKED"
                        )
                        conn.execute(
                            "UPDATE evidence_sources SET state = ?, updated_at = ? WHERE source_id = ?",
                            (mapped_state, now, cid),
                        )
                        queue.append(cid)

            conn.commit()
        return impacted

    def get_claim_standing(self, claim_id: str) -> ClaimStanding:
        with closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:
            row = conn.execute(
                "SELECT support_sets_json FROM derived_claims WHERE claim_id = ?",
                (claim_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown claim_id: {claim_id}")
            return self._compute_standing_locked(conn, claim_id, json.loads(row[0]))

    def list_valid_claims(self) -> list[str]:
        with closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:
            rows = conn.execute(
                "SELECT claim_id FROM derived_claims WHERE status = 'VALID' ORDER BY claim_id"
            ).fetchall()
            return [r[0] for r in rows]
