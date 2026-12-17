"""Tests for modular adapters, outage failover, model replacement, and verifier safety."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from openline_ifs.adapters import (
    CalibratedModelAdapter,
    FailoverAdapterChain,
    LocalDeterministicSolverAdapter,
)
from openline_ifs.allocator import ModelSuccessionController, TaskAllocator
from openline_ifs.authority import AuthorityBoundary, AuthorityViolation
from openline_ifs.budget import BudgetGovernor
from openline_ifs.crypto import SovereignIdentity
from openline_ifs.store import ResearchStore
from openline_ifs.verifiers import safe_eval_math


class TestAdaptersAndSuccession(unittest.TestCase):
    def test_provider_outage_failover_continues_work(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            budget = BudgetGovernor(Path(td) / "b.sqlite", max_compute_units=50.0)
            primary = CalibratedModelAdapter("primary-offline", tier="small-local", cost_cu_per_call=2.0, online=False)
            backup = LocalDeterministicSolverAdapter("backup-local")
            chain = FailoverAdapterChain([primary, backup])

            resp, errs = chain.execute(
                {"kind": "linear_2x2", "spec": {"a1": 1, "b1": 1, "c1": 5, "a2": 1, "b2": -1, "c2": 1}},
                budget,
            )
            self.assertEqual(len(errs), 1)
            self.assertEqual(resp.adapter_id, "backup-local")
            self.assertEqual(resp.output["solution"], {"x": 3.0, "y": 2.0})

    def test_verified_model_replacement_preserves_state_and_closes_old_epoch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ident = SovereignIdentity.generate(node_id="researcher")
            store = ResearchStore(td, identity=ident)
            auth = AuthorityBoundary(ident)
            proj = store.create_project(title="P", objective="O", active_model="model-a", epoch_id=auth.active_epoch_id)
            pid = proj["project_id"]
            mandate_a = auth.issue_mandate(holder_id="model-a", allowed_actions=("execute_task",))
            store.record_verified_artifact(
                project_id=pid, artifact_id="art-keep", kind="PROOF", title="T",
                content={"k": 1}, verification={"verified": True}, epoch_id=auth.active_epoch_id,
            )

            ctrl = ModelSuccessionController(store, auth)
            updated, mandate_b, epoch_rcpt = ctrl.replace_model(
                project_id=pid, old_model_id="model-a", new_model_id="model-b",
            )
            self.assertEqual(updated["active_model"], "model-b")
            self.assertEqual(updated["state"]["accepted_artifacts"], ["art-keep"])
            self.assertEqual(epoch_rcpt["payload"]["status"], "EPOCH_CLOSED")

            # Old model mandate is now refused
            with self.assertRaises(AuthorityViolation):
                auth.check_authority(mandate_a, action="execute_task")
            # New model mandate works
            auth.check_authority(mandate_b, action="execute_task")

    def test_safe_eval_math_blocks_code_injection(self) -> None:
        self.assertAlmostEqual(safe_eval_math("2*x + sqrt(y)", {"x": 3.0, "y": 16.0}), 10.0)
        for malicious in [
            "__import__('os').system('echo pwned')",
            "(1).__class__.__base__.__subclasses__()",
            "2 ** 1000000",
            "open('/etc/passwd')",
        ]:
            with self.assertRaises(ValueError):
                safe_eval_math(malicious, {})


if __name__ == "__main__":
    unittest.main()
