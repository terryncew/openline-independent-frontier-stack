"""Tests for selective premise withdrawal (RecallLedger) and crash recovery."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from openline_ifs.crypto import ReceiptVerificationError, SovereignIdentity, sha256_hex
from openline_ifs.recall import RecallLedger
from openline_ifs.store import ResearchStore


class TestRecallAndRecovery(unittest.TestCase):
    def test_selective_premise_withdrawal_preserves_independent_support(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ident = SovereignIdentity.generate(node_id="alice")
            ledger = RecallLedger(Path(td) / "recall.sqlite", ident)
            ledger.register_source("src-A", digest=sha256_hex("A"))
            ledger.register_source("src-B", digest=sha256_hex("B"))
            ledger.register_source("src-C", digest=sha256_hex("C"))

            # claim-1 depends ONLY on src-A
            ledger.register_claim("claim-1", support_sets=[["src-A"]])
            # claim-2 has TWO independent support sets: [src-A] OR [src-B]
            ledger.register_claim("claim-2", support_sets=[["src-A"], ["src-B"]])
            # claim-3 depends ONLY on src-C
            ledger.register_claim("claim-3", support_sets=[["src-C"]])

            # Revoke src-A -> ONLY claim-1 should be RECALLED; claim-2 & claim-3 stay VALID!
            ledger.update_source_state("src-A", new_state="REFUTED", reason="flawed_measurement")
            self.assertEqual(ledger.get_claim_standing("claim-1").status, "RECALLED")
            self.assertEqual(ledger.get_claim_standing("claim-2").status, "VALID")
            self.assertEqual(ledger.get_claim_standing("claim-3").status, "VALID")

    def test_checkpoint_crash_recovery_and_corruption_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store1 = ResearchStore(td)
            store1.save_checkpoint(
                workflow_id="wf-1", step_id="step-1", status="COMPLETED",
                result={"x": 4.0, "y": 2.0}, model_id="local-7b",
            )
            store1.save_checkpoint(
                workflow_id="wf-1", step_id="step-2", status="PENDING",
                result={"partial": True}, model_id="local-7b",
            )

            # Simulate fresh process after crash
            store2 = ResearchStore(td)
            recovered = store2.load_completed_checkpoints("wf-1")
            self.assertEqual(list(recovered.keys()), ["step-1"])
            self.assertEqual(recovered["step-1"]["result"]["x"], 4.0)

            # Tamper checkpoint in SQLite -> fail closed
            conn = sqlite3.connect(store2.db_path)
            conn.execute("UPDATE workflow_checkpoints SET result_json = '{\"x\":999}' WHERE step_id = 'step-1'")
            conn.commit()
            conn.close()
            with self.assertRaises(ReceiptVerificationError):
                store2.load_completed_checkpoints("wf-1")


if __name__ == "__main__":
    unittest.main()
