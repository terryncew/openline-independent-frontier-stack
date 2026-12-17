"""Receiver-owned authority boundary, scoped mandates, and durable monotonic STOP kill switch.

Implements the public OpenLine authority model (C002 hardened):
- The researcher (receiver) owns the authority boundary.
- All authority state (`stopped`, `stop_seq`, `epoch_index`, `active_epoch_id`,
  `revoked_epochs`, `revoked_holders`, issued `mandates`) is persisted in local
  SQLite (WAL mode, `BEGIN IMMEDIATE`) so STOP and epoch closure survive restarts.
- `check_authority()` verifies BOTH the Ed25519 signature over the canonical
  mandate body AND exact equality against the immutable receiver-owned stored
  mandate record; any in-memory mutation (e.g., via `dataclasses.replace`) fails
  closed with `AuthorityViolation`.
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

from .crypto import (
    SovereignIdentity,
    build_receipt,
    canonical_bytes,
    sha256_hex,
    verify_envelope,
)


class AuthorityViolation(Exception):
    """Raised when an operation violates receiver-owned authority boundaries."""


@dataclass(frozen=True)
class Mandate:
    """Scoped, epoch-bound authorization issued by the sovereign node."""

    mandate_id: str
    holder_id: str
    epoch_id: str
    stop_seq: int
    allowed_actions: tuple[str, ...]
    max_compute_units: float
    max_spend_usd: float
    expires_at: float
    issuer_pub: str
    signature_envelope: dict[str, Any]

    def canonical_body(self) -> dict[str, Any]:
        return {
            "mandate_id": self.mandate_id,
            "holder_id": self.holder_id,
            "epoch_id": self.epoch_id,
            "stop_seq": self.stop_seq,
            "allowed_actions": list(self.allowed_actions),
            "max_compute_units": float(self.max_compute_units),
            "max_spend_usd": float(self.max_spend_usd),
            "expires_at": float(self.expires_at),
        }


class AuthorityBoundary:
    """Durable receiver-owned authority boundary with fail-closed recovery."""

    def __init__(self, identity: SovereignIdentity, db_path: str | Path | None = None) -> None:
        self.identity = identity
        self.db_path: Path | None = Path(db_path) if db_path is not None else None
        self.stopped: bool = False
        self.stop_seq: int = 0
        self.epoch_index: int = 1
        self.active_epoch_id: str = f"epoch-0001-{uuid.uuid4().hex[:8]}"
        self.revoked_epochs: set[str] = set()
        self.revoked_holders: set[str] = set()
        self.mandates: dict[str, Mandate] = {}
        self.audit_receipts: list[dict[str, Any]] = []
        self._last_receipt_sha: str = "GENESIS"

        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_and_load_db()
        self._persisted_last_receipt_sha = self._last_receipt_sha

    def _init_and_load_db(self) -> None:
        assert self.db_path is not None
        try:
            with closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS authority_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        owner_pub TEXT NOT NULL,
                        stopped INTEGER NOT NULL CHECK(stopped IN (0, 1)),
                        stop_seq INTEGER NOT NULL,
                        epoch_index INTEGER NOT NULL,
                        active_epoch_id TEXT NOT NULL,
                        last_receipt_sha TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS revoked_epochs (
                        epoch_id TEXT PRIMARY KEY
                    );
                    CREATE TABLE IF NOT EXISTS revoked_holders (
                        holder_id TEXT PRIMARY KEY
                    );
                    CREATE TABLE IF NOT EXISTS issued_mandates (
                        mandate_id TEXT PRIMARY KEY,
                        body_json TEXT NOT NULL,
                        body_sha256 TEXT NOT NULL,
                        envelope_json TEXT NOT NULL
                    );
                    """
                )
                row = conn.execute(
                    "SELECT owner_pub, stopped, stop_seq, epoch_index, active_epoch_id, last_receipt_sha "
                    "FROM authority_state WHERE id = 1"
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO authority_state VALUES (1, ?, 0, 0, 1, ?, 'GENESIS')",
                        (self.identity.public_hex, self.active_epoch_id),
                    )
                    conn.commit()
                else:
                    owner_pub, stopped, stop_seq, epoch_index, active_epoch_id, last_sha = row
                    if owner_pub != self.identity.public_hex:
                        raise AuthorityViolation("authority_store_owner_key_mismatch")
                    if stop_seq < 0 or epoch_index < 1:
                        raise AuthorityViolation("corrupt_authority_counters")
                    self.stopped = bool(stopped)
                    self.stop_seq = int(stop_seq)
                    self.epoch_index = int(epoch_index)
                    self.active_epoch_id = str(active_epoch_id)
                    self._last_receipt_sha = str(last_sha)

                self.revoked_epochs = {r[0] for r in conn.execute("SELECT epoch_id FROM revoked_epochs").fetchall()}
                self.revoked_holders = {r[0] for r in conn.execute("SELECT holder_id FROM revoked_holders").fetchall()}

                for mid, bjson, bsha, ejson in conn.execute(
                    "SELECT mandate_id, body_json, body_sha256, envelope_json FROM issued_mandates"
                ).fetchall():
                    if sha256_hex(bjson.encode("utf-8")) != bsha:
                        raise AuthorityViolation(f"corrupt_stored_mandate:{mid}")
                    body = json.loads(bjson)
                    env = json.loads(ejson)
                    ok, reason, _ = verify_envelope(env, expected_pub=self.identity.public_hex)
                    if not ok:
                        raise AuthorityViolation(f"corrupt_stored_mandate_signature:{mid}:{reason}")
                    self.mandates[mid] = Mandate(
                        mandate_id=body["mandate_id"],
                        holder_id=body["holder_id"],
                        epoch_id=body["epoch_id"],
                        stop_seq=int(body["stop_seq"]),
                        allowed_actions=tuple(body["allowed_actions"]),
                        max_compute_units=float(body["max_compute_units"]),
                        max_spend_usd=float(body["max_spend_usd"]),
                        expires_at=float(body["expires_at"]),
                        issuer_pub=self.identity.public_hex,
                        signature_envelope=env,
                    )
        except AuthorityViolation:
            raise
        except Exception as exc:
            # Fail closed on corrupt SQLite state
            self.stopped = True
            raise AuthorityViolation(f"authority_store_recovery_failed:{type(exc).__name__}") from exc

    def _persist_state(self) -> None:
        if self.db_path is None:
            return
        with closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.execute(
                """
                UPDATE authority_state
                SET stopped = ?, stop_seq = ?, epoch_index = ?, active_epoch_id = ?, last_receipt_sha = ?
                WHERE id = 1 AND owner_pub = ? AND last_receipt_sha = ?
                """,
                (1 if self.stopped else 0, self.stop_seq, self.epoch_index, self.active_epoch_id, self._last_receipt_sha, self.identity.public_hex, self._persisted_last_receipt_sha),
            )
            if cursor.rowcount != 1:
                conn.rollback()
                self.stopped = True
                raise AuthorityViolation("stale_authority_snapshot_reopen_node")
            for ep in self.revoked_epochs:
                conn.execute("INSERT OR IGNORE INTO revoked_epochs VALUES (?)", (ep,))
            for h in self.revoked_holders:
                conn.execute("INSERT OR IGNORE INTO revoked_holders VALUES (?)", (h,))
            conn.commit()
            self._persisted_last_receipt_sha = self._last_receipt_sha

    def _persist_mandate(self, mandate: Mandate) -> None:
        if self.db_path is None:
            return
        raw_body = canonical_bytes(mandate.canonical_body())
        body_sha = sha256_hex(raw_body)
        with closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT OR REPLACE INTO issued_mandates VALUES (?, ?, ?, ?)",
                (mandate.mandate_id, raw_body.decode("utf-8"), body_sha, json.dumps(mandate.signature_envelope)),
            )
            conn.commit()

    def _record_receipt(
        self,
        *,
        operation: str,
        status: str,
        subject_id: str,
        content: dict[str, Any],
    ) -> dict[str, Any]:
        rcpt = build_receipt(
            self.identity,
            operation=operation,
            status=status,
            subject_id=subject_id,
            content_sha256=sha256_hex(content),
            epoch_id=self.active_epoch_id,
            prev_receipt_sha256=self._last_receipt_sha,
            metadata={"stop_seq": self.stop_seq},
        )
        self._last_receipt_sha = rcpt["payload_sha256"]
        self.audit_receipts.append(rcpt)
        self._persist_state()
        return rcpt

    def issue_mandate(
        self,
        *,
        holder_id: str,
        allowed_actions: list[str] | tuple[str, ...],
        max_compute_units: float = 100.0,
        max_spend_usd: float = 0.0,
        ttl_seconds: float = 3600.0,
    ) -> Mandate:
        """Issue a scoped mandate bound to the current active epoch and stop_seq."""
        if self.stopped:
            raise AuthorityViolation("node_stopped_cannot_issue_mandate")
        if not all(math.isfinite(x) for x in (max_spend_usd, max_compute_units, ttl_seconds)) or max_spend_usd < 0.0 or max_compute_units <= 0.0 or ttl_seconds <= 0.0:
            raise AuthorityViolation("invalid_mandate_limits")
        if holder_id in self.revoked_holders:
            raise AuthorityViolation(f"holder_revoked:{holder_id}")

        mandate_id = f"mnd-{uuid.uuid4().hex[:12]}"
        actions = tuple(sorted(set(allowed_actions)))
        expires_at = time.time() + float(ttl_seconds)
        body = {
            "mandate_id": mandate_id,
            "holder_id": holder_id,
            "epoch_id": self.active_epoch_id,
            "stop_seq": self.stop_seq,
            "allowed_actions": list(actions),
            "max_compute_units": float(max_compute_units),
            "max_spend_usd": float(max_spend_usd),
            "expires_at": expires_at,
        }
        env = self.identity.sign_payload(body)
        mandate = Mandate(
            mandate_id=mandate_id,
            holder_id=holder_id,
            epoch_id=self.active_epoch_id,
            stop_seq=self.stop_seq,
            allowed_actions=actions,
            max_compute_units=float(max_compute_units),
            max_spend_usd=float(max_spend_usd),
            expires_at=expires_at,
            issuer_pub=self.identity.public_hex,
            signature_envelope=env,
        )
        self.mandates[mandate_id] = mandate
        self._persist_mandate(mandate)
        self._record_receipt(
            operation="issue_mandate",
            status="GRANTED",
            subject_id=mandate_id,
            content=body,
        )
        return mandate

    def check_authority(
        self,
        mandate: Mandate,
        *,
        action: str,
        requested_compute_units: float = 0.0,
        requested_spend_usd: float = 0.0,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Fail-closed check verifying signature, canonical body binding, and stored authority."""
        ts = time.time() if now is None else now

        def _refuse(reason: str) -> None:
            self._record_receipt(
                operation=f"check_authority:{action}",
                status="REFUSED",
                subject_id=getattr(mandate, "mandate_id", "unknown"),
                content={"reason": reason, "holder_id": getattr(mandate, "holder_id", "unknown"), "action": action},
            )
            raise AuthorityViolation(reason)

        if self.stopped:
            _refuse("node_stopped")
        if not isinstance(mandate, Mandate):
            _refuse("invalid_mandate_type")
        if mandate.issuer_pub != self.identity.public_hex:
            _refuse("foreign_issuer_rejected")

        # Cryptographically verify signature AND bind mandate object fields to signed canonical payload
        ok, sig_reason, _ = verify_envelope(mandate.signature_envelope, expected_pub=self.identity.public_hex)
        if not ok:
            _refuse(f"mandate_signature_invalid:{sig_reason}")
        if canonical_bytes(mandate.canonical_body()) != canonical_bytes(mandate.signature_envelope["payload"]):
            _refuse("mandate_tampered_fields_do_not_match_signed_payload")

        # Verify against immutable receiver-owned stored authority record
        stored = self.mandates.get(mandate.mandate_id)
        if stored is None:
            _refuse("unknown_mandate")
        if canonical_bytes(stored.canonical_body()) != canonical_bytes(mandate.canonical_body()):
            _refuse("mandate_mismatch_against_receiver_store")

        if stored.stop_seq != self.stop_seq:
            _refuse("old_authority_dead_stop_seq_mismatch")
        if stored.epoch_id != self.active_epoch_id or stored.epoch_id in self.revoked_epochs:
            _refuse("revoked_or_superseded_epoch")
        if stored.holder_id in self.revoked_holders:
            _refuse("holder_revoked")
        if ts > stored.expires_at:
            _refuse("mandate_expired")
        if action not in stored.allowed_actions:
            _refuse(f"action_not_authorized:{action}")
        if not all(math.isfinite(x) and x >= 0 for x in (requested_compute_units, requested_spend_usd)):
            _refuse("invalid_requested_limits")
        if requested_compute_units > stored.max_compute_units:
            _refuse("compute_budget_exceeds_mandate")
        if requested_spend_usd > stored.max_spend_usd:
            _refuse("spend_exceeds_mandate")

        return self._record_receipt(
            operation=f"check_authority:{action}",
            status="AUTHORIZED",
            subject_id=stored.mandate_id,
            content={"holder_id": stored.holder_id, "action": action},
        )

    def advance_epoch(self, *, revoke_holder: str | None = None, reason: str = "model_replacement") -> dict[str, Any]:
        """Close the current epoch and open a fresh epoch (persisted atomically)."""
        old_epoch = self.active_epoch_id
        self.revoked_epochs.add(old_epoch)
        if revoke_holder:
            self.revoked_holders.add(revoke_holder)
        self.epoch_index += 1
        self.active_epoch_id = f"epoch-{self.epoch_index:04d}-{uuid.uuid4().hex[:8]}"
        return self._record_receipt(
            operation="advance_epoch",
            status="EPOCH_CLOSED",
            subject_id=old_epoch,
            content={
                "old_epoch": old_epoch,
                "new_epoch": self.active_epoch_id,
                "revoked_holder": revoke_holder,
                "reason": reason,
            },
        )

    def stop(self, reason: str = "owner_stop") -> dict[str, Any]:
        """Activate durable kill switch: freeze state mutation and retire prior stop_seq."""
        self.stopped = True
        self.stop_seq += 1
        self.revoked_epochs.add(self.active_epoch_id)
        return self._record_receipt(
            operation="stop",
            status="STOPPED",
            subject_id=self.active_epoch_id,
            content={"reason": reason, "new_stop_seq": self.stop_seq},
        )

    def clear_stop(self, reason: str = "owner_resume") -> dict[str, Any]:
        """Resume operations in a brand-new epoch; old mandates remain permanently dead."""
        self.stopped = False
        self.epoch_index += 1
        self.active_epoch_id = f"epoch-{self.epoch_index:04d}-{uuid.uuid4().hex[:8]}"
        return self._record_receipt(
            operation="clear_stop",
            status="RESUMED",
            subject_id=self.active_epoch_id,
            content={"reason": reason, "stop_seq": self.stop_seq, "new_epoch": self.active_epoch_id},
        )
