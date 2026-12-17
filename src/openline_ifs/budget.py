"""Explicit computational budget governor with zero automatic expenditure and nonlocal gating.

Design invariants (C002 hardened):
- Paid commercial API dispatch defaults to OFF (`allow_paid_dispatch=False`,
  `max_spend_usd=0.0`).
- Nonlocal network dispatch ALSO defaults to OFF (`allow_nonlocal_dispatch=False`),
  blocking outbound probes and requests even when quoted USD is 0.0.
- Request size is bounded (`max_prompt_chars=32_000`, `max_tokens=4096`).
- Every dispatch reserves worst-case compute units (`CU`) and USD *before*
  calling a model adapter; missing post-dispatch usage holds worst-case conservatively.
- State is persisted in SQLite (`BEGIN IMMEDIATE`) so budgets survive restarts.
"""
from __future__ import annotations

import math
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class BudgetExceeded(Exception):
    """Raised when a model call would breach the USD, CU, or request-size cap."""


class PaidDispatchDisabled(BudgetExceeded):
    """Raised when a paid commercial model is invoked while paid dispatch is OFF."""


class NonlocalDispatchDisabled(BudgetExceeded):
    """Raised when a nonlocal network adapter is invoked while nonlocal dispatch is OFF."""


@dataclass(frozen=True)
class BudgetReservation:
    reservation_id: str
    adapter_id: str
    reserved_cu: float
    reserved_usd: float
    created_at: float


class BudgetGovernor:
    """Durable, reservation-based compute-unit (CU), USD, and nonlocal-network governor."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        max_compute_units: float = 1000.0,
        max_spend_usd: float = 0.0,
        allow_paid_dispatch: bool = False,
        allow_nonlocal_dispatch: bool = False,
        max_prompt_chars: int = 32_000,
        max_tokens: int = 4096,
    ) -> None:
        if not math.isfinite(max_compute_units) or max_compute_units < 0.0:
            raise ValueError("max_compute_units must be finite and >= 0")
        if not math.isfinite(max_spend_usd) or max_spend_usd < 0.0:
            raise ValueError("max_spend_usd must be finite and >= 0")
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_compute_units = float(max_compute_units)
        self.max_spend_usd = float(max_spend_usd)
        self.allow_paid_dispatch = bool(allow_paid_dispatch)
        self.allow_nonlocal_dispatch = bool(allow_nonlocal_dispatch)
        self.max_prompt_chars = int(max_prompt_chars)
        self.max_tokens = int(max_tokens)
        self._lock = threading.RLock()
        self._init_db()

    def _init_db(self) -> None:
        with self._lock, closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS budget_reservations (
                    reservation_id TEXT PRIMARY KEY,
                    adapter_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('OPEN', 'SETTLED', 'HELD', 'RELEASED', 'REFUSED')),
                    reserved_cu REAL NOT NULL,
                    settled_cu REAL NOT NULL DEFAULT 0.0,
                    reserved_usd REAL NOT NULL,
                    settled_usd REAL NOT NULL DEFAULT 0.0,
                    note TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.commit()

    def _totals_locked(self, conn: sqlite3.Connection) -> tuple[float, float, float, float]:
        row = conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN status IN ('SETTLED', 'HELD') THEN settled_cu ELSE 0.0 END), 0.0),
                COALESCE(SUM(CASE WHEN status = 'OPEN' THEN reserved_cu ELSE 0.0 END), 0.0),
                COALESCE(SUM(CASE WHEN status IN ('SETTLED', 'HELD') THEN settled_usd ELSE 0.0 END), 0.0),
                COALESCE(SUM(CASE WHEN status = 'OPEN' THEN reserved_usd ELSE 0.0 END), 0.0)
            FROM budget_reservations
            """
        ).fetchone()
        return float(row[0]), float(row[1]), float(row[2]), float(row[3])

    def summary(self) -> dict[str, Any]:
        with self._lock, closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:
            settled_cu, open_cu, settled_usd, open_usd = self._totals_locked(conn)
            return {
                "max_compute_units": self.max_compute_units,
                "settled_cu": round(settled_cu, 6),
                "open_cu": round(open_cu, 6),
                "committed_cu": round(settled_cu + open_cu, 6),
                "remaining_cu": round(max(0.0, self.max_compute_units - (settled_cu + open_cu)), 6),
                "max_spend_usd": self.max_spend_usd,
                "settled_usd": round(settled_usd, 6),
                "open_usd": round(open_usd, 6),
                "committed_usd": round(settled_usd + open_usd, 6),
                "remaining_usd": round(max(0.0, self.max_spend_usd - (settled_usd + open_usd)), 6),
                "allow_paid_dispatch": self.allow_paid_dispatch,
                "allow_nonlocal_dispatch": self.allow_nonlocal_dispatch,
                "max_prompt_chars": self.max_prompt_chars,
                "max_tokens": self.max_tokens,
            }

    def check_dispatch_policy(
        self,
        *,
        adapter_id: str,
        is_local: bool,
        worst_case_usd: float,
        prompt_chars: int = 0,
    ) -> None:
        """Fail-closed pre-probe policy check before any network or model call."""
        if not is_local and not self.allow_nonlocal_dispatch:
            raise NonlocalDispatchDisabled(
                f"Nonlocal dispatch is disabled by default (blocked {adapter_id} before network probe)."
            )
        if worst_case_usd > 0.0 and not self.allow_paid_dispatch:
            raise PaidDispatchDisabled(
                f"Paid dispatch is disabled (requested ${worst_case_usd:.4f} on {adapter_id})."
            )
        if prompt_chars > self.max_prompt_chars:
            raise BudgetExceeded(
                f"Prompt length {prompt_chars} exceeds max_prompt_chars ({self.max_prompt_chars})."
            )

    def reserve(
        self,
        *,
        adapter_id: str,
        worst_case_cu: float,
        worst_case_usd: float = 0.0,
        is_local: bool = True,
        prompt_chars: int = 0,
    ) -> BudgetReservation:
        """Atomically reserve compute units and USD prior to model dispatch."""
        if not math.isfinite(worst_case_cu) or worst_case_cu < 0.0:
            raise ValueError("worst_case_cu must be finite and >= 0")
        if not math.isfinite(worst_case_usd) or worst_case_usd < 0.0:
            raise ValueError("worst_case_usd must be finite and >= 0")

        now = time.time()
        res_id = f"res-{uuid.uuid4().hex[:12]}"

        with self._lock, closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                settled_cu, open_cu, settled_usd, open_usd = self._totals_locked(conn)
                if not is_local and not self.allow_nonlocal_dispatch:
                    conn.execute(
                        "INSERT INTO budget_reservations VALUES (?, ?, 'REFUSED', ?, 0.0, ?, 0.0, ?, ?, ?)",
                        (res_id, adapter_id, worst_case_cu, worst_case_usd, "nonlocal_dispatch_disabled", now, now),
                    )
                    conn.commit()
                    raise NonlocalDispatchDisabled(
                        f"Nonlocal dispatch is disabled by default (blocked {adapter_id})."
                    )
                if worst_case_usd > 0.0 and not self.allow_paid_dispatch:
                    conn.execute(
                        "INSERT INTO budget_reservations VALUES (?, ?, 'REFUSED', ?, 0.0, ?, 0.0, ?, ?, ?)",
                        (res_id, adapter_id, worst_case_cu, worst_case_usd, "paid_dispatch_disabled", now, now),
                    )
                    conn.commit()
                    raise PaidDispatchDisabled(
                        f"Paid dispatch is disabled (requested ${worst_case_usd:.4f} on {adapter_id})."
                    )
                if prompt_chars > self.max_prompt_chars:
                    conn.execute(
                        "INSERT INTO budget_reservations VALUES (?, ?, 'REFUSED', ?, 0.0, ?, 0.0, ?, ?, ?)",
                        (res_id, adapter_id, worst_case_cu, worst_case_usd, "prompt_too_large", now, now),
                    )
                    conn.commit()
                    raise BudgetExceeded(
                        f"Prompt length {prompt_chars} exceeds max_prompt_chars ({self.max_prompt_chars})."
                    )
                if settled_usd + open_usd + worst_case_usd > self.max_spend_usd + 1e-12:
                    conn.execute(
                        "INSERT INTO budget_reservations VALUES (?, ?, 'REFUSED', ?, 0.0, ?, 0.0, ?, ?, ?)",
                        (res_id, adapter_id, worst_case_cu, worst_case_usd, "usd_cap_exceeded", now, now),
                    )
                    conn.commit()
                    raise BudgetExceeded(
                        f"USD cap exceeded: committed={settled_usd + open_usd:.4f}, "
                        f"requested={worst_case_usd:.4f}, cap={self.max_spend_usd:.4f}"
                    )
                if settled_cu + open_cu + worst_case_cu > self.max_compute_units + 1e-12:
                    conn.execute(
                        "INSERT INTO budget_reservations VALUES (?, ?, 'REFUSED', ?, 0.0, ?, 0.0, ?, ?, ?)",
                        (res_id, adapter_id, worst_case_cu, worst_case_usd, "cu_cap_exceeded", now, now),
                    )
                    conn.commit()
                    raise BudgetExceeded(
                        f"Compute-unit cap exceeded: committed={settled_cu + open_cu:.2f}, "
                        f"requested={worst_case_cu:.2f}, cap={self.max_compute_units:.2f}"
                    )

                conn.execute(
                    "INSERT INTO budget_reservations VALUES (?, ?, 'OPEN', ?, 0.0, ?, 0.0, '', ?, ?)",
                    (res_id, adapter_id, worst_case_cu, worst_case_usd, now, now),
                )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

        return BudgetReservation(
            reservation_id=res_id,
            adapter_id=adapter_id,
            reserved_cu=float(worst_case_cu),
            reserved_usd=float(worst_case_usd),
            created_at=now,
        )

    def settle(
        self,
        reservation: BudgetReservation,
        *,
        actual_cu: float | None = None,
        actual_usd: float | None = None,
        note: str = "",
    ) -> None:
        """Reconcile an open reservation. Missing usage holds worst-case conservatively."""
        now = time.time()
        if actual_cu is None or actual_usd is None:
            status = "HELD"
            s_cu = reservation.reserved_cu
            s_usd = reservation.reserved_usd
            final_note = note or "usage_missing_worst_case_held"
        else:
            status = "SETTLED"
            s_cu = max(0.0, float(actual_cu))
            s_usd = max(0.0, float(actual_usd))
            final_note = note

        with self._lock, closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE budget_reservations
                SET status = ?, settled_cu = ?, settled_usd = ?, note = ?, updated_at = ?
                WHERE reservation_id = ? AND status = 'OPEN'
                """,
                (status, s_cu, s_usd, final_note, now, reservation.reservation_id),
            )
            conn.commit()

    def release(self, reservation: BudgetReservation, *, reason: str = "provider_refused_before_execution") -> None:
        """Release an open reservation at $0 / 0 CU when the provider explicitly refused execution."""
        now = time.time()
        with self._lock, closing(sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE budget_reservations
                SET status = 'RELEASED', settled_cu = 0.0, settled_usd = 0.0, note = ?, updated_at = ?
                WHERE reservation_id = ? AND status = 'OPEN'
                """,
                (reason, now, reservation.reservation_id),
            )
            conn.commit()
