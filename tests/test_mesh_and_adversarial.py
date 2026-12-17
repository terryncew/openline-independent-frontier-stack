"""Tests for the Decentralized Research Mesh, permissionless challenge/correction, and adversarial defense."""
from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from openline_ifs.mesh import SovereignResearchNode


class TestMeshAndAdversarial(unittest.TestCase):
    def test_provenance_vs_validity_separation_and_sybil_resistance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            honest = SovereignResearchNode(base / "honest", node_id="honest-node")
            eve = SovereignResearchNode(base / "eve", node_id="eve-node")
            sybils = [SovereignResearchNode(base / f"syb_{i}", node_id=f"sybil-{i}") for i in range(5)]

            spec = {"equations": ["x + y = 10", "x - y = 2"], "tolerance": 1e-6}
            # Eve signs a cryptographically VALID receipt for a mathematically FALSE claim
            eve_claim = eve.publish_artifact(
                artifact_id="eve-false-1",
                kind="CLAIM",
                objective_id="obj-1",
                title="False claim",
                content={"solution": {"x": 100.0, "y": 100.0}},
                verifier_name="equation",
                verification_spec=spec,
            )
            res = honest.ingest_artifact(eve_claim)
            self.assertEqual(res.receipt_status, "RECEIPT_VALID")  # Provenance valid
            self.assertEqual(res.validity_status, "QUARANTINED")   # Math falsified!

            # 5 Sybil peers publish valid REPRODUCTION endorsements for Eve's false claim
            for s in sybils:
                endorsement = s.publish_reproduction(
                    target_artifact_id="eve-false-1",
                    objective_id="obj-1",
                    reproduced=True,
                    verification_report={"sybil": True},
                )
                honest.ingest_artifact(endorsement)

            # Honest node MUST keep eve-false-1 QUARANTINED (sybil votes cannot override deterministic falsification)
            self.assertEqual(honest.local_standing["eve-false-1"]["validity_status"], "QUARANTINED")
            self.assertEqual(honest.inherit_verified_artifacts("obj-1"), [])

    def test_permissionless_challenge_and_correction_without_author_consent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            alice = SovereignResearchNode(base / "alice", node_id="alice")
            carol = SovereignResearchNode(base / "carol", node_id="carol")
            spec = {"equations": ["2*x + y = 10", "x - y = 2"], "tolerance": 1e-6}
            alice.register_objective_spec("obj-2", verifier_name="equation", spec=spec)
            carol.register_objective_spec("obj-2", verifier_name="equation", spec=spec)

            # Alice publishes an unverified conjecture
            alice.publish_artifact(
                artifact_id="alice-draft",
                kind="CLAIM",
                objective_id="obj-2",
                title="Draft conjecture",
                content={"solution": {"x": 5.0, "y": 0.0}},
                verifier_name=None,
            )
            carol.sync_from_peer(alice)
            # Carol publishes a verified correction WITHOUT Alice's permission
            carol.publish_correction(
                target_artifact_id="alice-draft",
                objective_id="obj-2",
                title="Verified correction x=4, y=2",
                corrected_content={"solution": {"x": 4.0, "y": 2.0}},
                verifier_name="equation",
                verification_spec=spec,
            )
            alice.sync_from_peer(carol)
            self.assertEqual(alice.local_standing["alice-draft"]["validity_status"], "SUPERSEDED")
            inherited = alice.inherit_verified_artifacts("obj-2")
            self.assertEqual(len(inherited), 1)
            self.assertEqual(inherited[0]["author_node_id"], "carol")
            self.assertEqual(inherited[0]["content"]["solution"], {"x": 4.0, "y": 2.0})

    def test_rejects_forged_tampered_and_spoofed_author_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            alice = SovereignResearchNode(base / "alice", node_id="alice")
            bob = SovereignResearchNode(base / "bob", node_id="bob")
            env = alice.publish_artifact(
                artifact_id="a-ok",
                kind="CLAIM",
                objective_id="obj-3",
                title="Legit",
                content={"v": 1},
            )

            # 1. Tampered content
            t1 = copy.deepcopy(env)
            t1["payload"]["content"]["v"] = 999
            r1 = bob.ingest_artifact(t1)
            self.assertFalse(r1.accepted_into_mesh)
            self.assertEqual(r1.receipt_status, "REJECTED_CRYPTO")

            # 2. Author pubkey spoofing (signed by bob, claims alice's pubkey)
            spoof_payload = copy.deepcopy(env["payload"])
            spoof_payload["artifact_id"] = "spoof-1"
            spoof_env = bob.identity.sign_payload(spoof_payload)
            r2 = alice.ingest_artifact(spoof_env)
            self.assertFalse(r2.accepted_into_mesh)
            self.assertEqual(r2.reason, "author_pub_spoofing_detected")


if __name__ == "__main__":
    unittest.main()
