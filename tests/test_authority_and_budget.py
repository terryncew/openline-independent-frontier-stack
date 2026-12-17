"""Tests for receiver-owned authority boundaries, STOP kill switch, and budget governor."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from openline_ifs.authority import AuthorityBoundary, AuthorityViolation
from openline_ifs.budget import BudgetExceeded, BudgetGovernor, PaidDispatchDisabled
from openline_ifs.crypto import SovereignIdentity


class TestAuthorityAndBudget(unittest.TestCase):
    def test_monotonic_stop_seq_kills_old_mandates_permanently(self) -> None:
        ident = SovereignIdentity.generate(node_id="owner")
        auth = AuthorityBoundary(ident)
        m1 = auth.issue_mandate(holder_id="worker-a", allowed_actions=("execute_task",), max_compute_units=50.0)
        auth.check_authority(m1, action="execute_task", requested_compute_units=10.0)

        # Invoke STOP
        auth.stop(reason="emergency_halt")
        with self.assertRaises(AuthorityViolation):
            auth.check_authority(m1, action="execute_task")

        # Even after clear_stop, old mandate m1 MUST stay permanently dead (monotonic stop_seq)
        auth.clear_stop(reason="resumed")
        with self.assertRaises(AuthorityViolation) as ctx:
            auth.check_authority(m1, action="execute_task")
        self.assertIn("stop_seq", str(ctx.exception))

        # Fresh mandate in new epoch succeeds
        m2 = auth.issue_mandate(holder_id="worker-b", allowed_actions=("execute_task",), max_compute_units=50.0)
        rcpt = auth.check_authority(m2, action="execute_task", requested_compute_units=5.0)
        self.assertEqual(rcpt["payload"]["status"], "AUTHORIZED")

    def test_scope_and_foreign_issuer_rejected(self) -> None:
        owner = SovereignIdentity.generate(node_id="owner")
        other = SovereignIdentity.generate(node_id="other")
        auth_owner = AuthorityBoundary(owner)
        auth_other = AuthorityBoundary(other)

        m_scoped = auth_owner.issue_mandate(holder_id="w1", allowed_actions=("read_only",), max_compute_units=10.0)
        with self.assertRaises(AuthorityViolation):
            auth_owner.check_authority(m_scoped, action="execute_task")

        m_foreign = auth_other.issue_mandate(holder_id="w1", allowed_actions=("execute_task",), max_compute_units=10.0)
        with self.assertRaises(AuthorityViolation):
            auth_owner.check_authority(m_foreign, action="execute_task")

    def test_zero_auto_spend_and_reservation_caps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gov = BudgetGovernor(Path(td) / "b.sqlite", max_compute_units=10.0, max_spend_usd=0.0, allow_paid_dispatch=False)
            # Paid dispatch refused by default
            with self.assertRaises(PaidDispatchDisabled):
                gov.reserve(adapter_id="commercial", worst_case_cu=2.0, worst_case_usd=0.05)

            # Local CU reservation works and settles
            r1 = gov.reserve(adapter_id="local-7b", worst_case_cu=6.0, worst_case_usd=0.0)
            self.assertAlmostEqual(gov.summary()["open_cu"], 6.0)
            gov.settle(r1, actual_cu=4.0, actual_usd=0.0)
            self.assertAlmostEqual(gov.summary()["settled_cu"], 4.0)
            self.assertAlmostEqual(gov.summary()["remaining_cu"], 6.0)

            # Missing usage holds worst-case conservatively
            r2 = gov.reserve(adapter_id="local-7b", worst_case_cu=5.0, worst_case_usd=0.0)
            gov.settle(r2, actual_cu=None, actual_usd=None)
            self.assertAlmostEqual(gov.summary()["settled_cu"], 9.0)

            # Exceeding remaining 1.0 CU fails closed
            with self.assertRaises(BudgetExceeded):
                gov.reserve(adapter_id="local-7b", worst_case_cu=2.0, worst_case_usd=0.0)


if __name__ == "__main__":
    unittest.main()
