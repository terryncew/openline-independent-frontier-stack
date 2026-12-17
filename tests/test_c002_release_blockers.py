"""C002 Release-Blocker Regression Suite & Contract Tests.

Directly encodes executable counterexamples for all 9 C001 release blockers
(M1, M2, M3, M4, M5, A1, A2, B1, IP1), plus duplicate-ID conflict rejection,
digest-pinned dependency propagation (out-of-order + withdrawal), malformed /
oversized packet guards, mock HTTP adapter contracts, and a true cross-process
CLI mesh collaboration test across independent node directories.
"""
from __future__ import annotations

import dataclasses
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openline_ifs.adapters import OllamaAdapter, OpenAICompatibleAdapter
from openline_ifs.authority import AuthorityViolation
from openline_ifs.budget import BudgetExceeded, BudgetGovernor, NonlocalDispatchDisabled
from openline_ifs.mesh import MAX_ARTIFACT_BYTES, SovereignResearchNode


REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeHTTPResponse:
    def __init__(self, payload: dict, status: int = 200) -> None:
        self.status = status
        self._data = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class TestC002ReleaseBlockers(unittest.TestCase):
    def test_M1_peer_reproduction_never_promotes_unverified_claim(self) -> None:
        """Blocker M1: Signed REPRODUCTION with empty report must NOT promote unverified claim."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            alice = SovereignResearchNode(base / "alice", node_id="alice")
            bob = SovereignResearchNode(base / "bob", node_id="bob")
            carol = SovereignResearchNode(base / "carol", node_id="carol")

            claim = alice.publish_artifact(
                artifact_id="false-unverified-1",
                kind="CLAIM",
                objective_id="obj-m1",
                title="Unsupported false claim",
                content={"statement": "2 + 2 = 5"},
                verifier_name=None,
            )
            bob.ingest_artifact(claim)
            carol.ingest_artifact(claim)

            repro_bob = bob.publish_reproduction(
                target_artifact_id="false-unverified-1",
                objective_id="obj-m1",
                reproduced=True,
                verification_report={},
            )
            repro_carol = carol.publish_reproduction(
                target_artifact_id="false-unverified-1",
                objective_id="obj-m1",
                reproduced=True,
                verification_report={},
            )
            alice.ingest_artifact(repro_bob)
            alice.ingest_artifact(repro_carol)

            st = alice.local_standing["false-unverified-1"]
            self.assertEqual(st["validity_status"], "UNVERIFIED_CLAIM")
            self.assertEqual(st["peer_reproductions"]["positive_peers"], 2)
            self.assertEqual(alice.inherit_verified_artifacts("obj-m1"), [])
            # REPRODUCTION itself is RECORDED_ASSERTION, not VERIFIED_REPRODUCED
            self.assertEqual(
                alice.local_standing[repro_bob["payload"]["artifact_id"]]["validity_status"],
                "RECORDED_ASSERTION",
            )

    def test_M2_unsupported_challenge_never_refutes_and_correction_binds_target(self) -> None:
        """Blocker M2: Unsupported CHALLENGE cannot mark target REFUTED; CORRECTION must match target."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            alice = SovereignResearchNode(base / "alice", node_id="alice")
            bob = SovereignResearchNode(base / "bob", node_id="bob")

            spec = {"equations": ["x - 1 = 0"], "tolerance": 1e-6}
            alice.register_objective_spec("obj-m2-verif", verifier_name="equation", spec=spec)
            bob.register_objective_spec("obj-m2-verif", verifier_name="equation", spec=spec)

            # 1) Verified claim challenged by unsupported falsified=True -> stays VERIFIED_REPRODUCED
            verified_env = alice.publish_artifact(
                artifact_id="verif-1",
                kind="PROOF",
                objective_id="obj-m2-verif",
                title="Valid x=1",
                content={"solution": {"x": 1.0}},
                verifier_name="equation",
                verification_spec=spec,
            )
            bob.ingest_artifact(verified_env)
            bogus_chal = bob.publish_challenge(
                target_artifact_id="verif-1",
                objective_id="obj-m2-verif",
                reason="I claim it is false without proof",
                counter_evidence={"falsified": True},
            )
            alice.ingest_artifact(bogus_chal)
            self.assertEqual(alice.local_standing["verif-1"]["validity_status"], "VERIFIED_REPRODUCED")
            self.assertEqual(len(alice.local_standing["verif-1"]["open_challenges"]), 1)

            # 2) Unverified claim challenged by unsupported falsified=True -> CONTESTED, NEVER REFUTED
            alice.publish_artifact(
                artifact_id="unverif-1",
                kind="CLAIM",
                objective_id="obj-m2-open",
                title="Open conjecture",
                content={"estimate": 42},
            )
            bob.sync_from_peer(alice)
            chal2 = bob.publish_challenge(
                target_artifact_id="unverif-1",
                objective_id="obj-m2-open",
                reason="Unsupported refutation claim",
                counter_evidence={"falsified": True},
            )
            alice.ingest_artifact(chal2)
            self.assertEqual(alice.local_standing["unverif-1"]["validity_status"], "CONTESTED")
            self.assertNotEqual(alice.local_standing["unverif-1"]["validity_status"], "REFUTED")

            # 3) Correction targeting a mismatched objective cannot verify or supersede
            bad_corr = bob.publish_correction(
                target_artifact_id="unverif-1",
                objective_id="obj-m2-verif",  # mismatch: target belongs to obj-m2-open!
                title="Mismatched objective correction",
                corrected_content={"solution": {"x": 1.0}},
                verifier_name="equation",
                verification_spec=spec,
            )
            alice.ingest_artifact(bad_corr)
            self.assertEqual(
                alice.local_standing[bad_corr["payload"]["artifact_id"]]["validity_status"],
                "UNVERIFIED_CLAIM",
            )
            self.assertEqual(alice.local_standing["unverif-1"]["validity_status"], "CONTESTED")

    def test_M3_mesh_artifacts_specs_and_standings_persist_across_restart(self) -> None:
        """Blocker M3: Reopening same node directory preserves all artifacts, specs, and standings."""
        with tempfile.TemporaryDirectory() as td:
            node_dir = Path(td) / "node_a"
            spec = {"equations": ["x + y = 5", "x - y = 1"], "tolerance": 1e-6}

            n1 = SovereignResearchNode(node_dir, node_id="node-a")
            n1.register_objective_spec("obj-m3", verifier_name="equation", spec=spec)
            n1.publish_artifact(
                artifact_id="a1",
                kind="EXPERIMENT",
                objective_id="obj-m3",
                title="Verified x=3, y=2",
                content={"solution": {"x": 3.0, "y": 2.0}},
                verifier_name="equation",
                verification_spec=spec,
            )
            n1.publish_artifact(
                artifact_id="a2",
                kind="CLAIM",
                objective_id="obj-m3-unverif",
                title="Open claim",
                content={"note": "pending"},
            )
            n1.publish_artifact(
                artifact_id="a3",
                kind="CLAIM",
                objective_id="obj-m3",
                title="False claim",
                content={"solution": {"x": 99.0, "y": 99.0}},
                verifier_name="equation",
                verification_spec=spec,
            )
            self.assertEqual(len(n1.artifacts), 3)

            # Reopen fresh instance on the exact same directory
            n2 = SovereignResearchNode(node_dir)
            self.assertEqual(n2.node_id, "node-a")
            self.assertEqual(len(n2.artifacts), 3)
            self.assertIn("obj-m3", n2.objective_specs)
            self.assertEqual(n2.local_standing["a1"]["validity_status"], "VERIFIED_REPRODUCED")
            self.assertEqual(n2.local_standing["a2"]["validity_status"], "UNVERIFIED_CLAIM")
            self.assertEqual(n2.local_standing["a3"]["validity_status"], "QUARANTINED")

    def test_A1_mandate_tampering_via_dataclasses_replace_rejected(self) -> None:
        """Blocker A1: Mutating issued Mandate via dataclasses.replace must be rejected."""
        with tempfile.TemporaryDirectory() as td:
            node = SovereignResearchNode(Path(td) / "n", node_id="node-a1")
            m = node.authority.issue_mandate(
                holder_id="worker-small",
                allowed_actions=("execute_task",),
                max_compute_units=10.0,
                max_spend_usd=0.0,
            )
            # Legitimate call succeeds
            node.authority.check_authority(m, action="execute_task", requested_compute_units=2.0, requested_spend_usd=0.0)

            # Counterexample: expand action & budgets via dataclasses.replace while keeping original signature
            tampered_budget = dataclasses.replace(m, max_compute_units=99999.0, max_spend_usd=500.0)
            with self.assertRaises(AuthorityViolation):
                node.authority.check_authority(tampered_budget, action="execute_task", requested_compute_units=50.0)

            tampered_action = dataclasses.replace(m, allowed_actions=("execute_task", "admin_override"))
            with self.assertRaises(AuthorityViolation):
                node.authority.check_authority(tampered_action, action="admin_override")

            tampered_holder = dataclasses.replace(m, holder_id="attacker")
            with self.assertRaises(AuthorityViolation):
                node.authority.check_authority(tampered_holder, action="execute_task")

    def test_A2_stop_and_epoch_persist_across_restart(self) -> None:
        """Blocker A2: STOP state, stop_seq, and authority epoch must survive node restart."""
        with tempfile.TemporaryDirectory() as td:
            node_dir = Path(td) / "node_a2"
            n1 = SovereignResearchNode(node_dir, node_id="node-a2")
            m = n1.authority.issue_mandate(
                holder_id="worker-1",
                allowed_actions=("execute_task",),
                max_compute_units=50.0,
                max_spend_usd=0.0,
            )
            n1.authority.stop(reason="emergency_halt")
            self.assertTrue(n1.authority.stopped)
            seq_before = n1.authority.stop_seq
            epoch_before = n1.authority.active_epoch_id

            # Reopen node on same directory
            n2 = SovereignResearchNode(node_dir)
            self.assertTrue(n2.authority.stopped)
            self.assertEqual(n2.authority.stop_seq, seq_before)
            self.assertEqual(n2.authority.active_epoch_id, epoch_before)
            with self.assertRaises(AuthorityViolation):
                n2.authority.check_authority(m, action="execute_task")

    def test_M4_self_certifying_lax_tolerance_rejected(self) -> None:
        """Blocker M4: Author-supplied tolerance=1000 cannot certify x=999 for x=1."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            alice = SovereignResearchNode(base / "alice", node_id="alice")
            eve = SovereignResearchNode(base / "eve", node_id="eve")

            # Case 1: Unapproved objective with lax tolerance=1000
            eve_env = eve.publish_artifact(
                artifact_id="eve-lax-1",
                kind="CLAIM",
                objective_id="obj-m4-unapproved",
                title="x=999 solves x=1 within tol=1000",
                content={"solution": {"x": 999.0}},
                verifier_name="equation",
                verification_spec={"equations": ["x = 1"], "tolerance": 1000.0},
            )
            res1 = alice.ingest_artifact(eve_env)
            self.assertNotEqual(res1.validity_status, "VERIFIED_REPRODUCED")
            self.assertEqual(res1.validity_status, "QUARANTINED")

            # Case 2: Unapproved objective with tight author-supplied spec STILL cannot self-certify
            eve_self = eve.publish_artifact(
                artifact_id="eve-self-cert",
                kind="CLAIM",
                objective_id="obj-m4-unapproved",
                title="Self-certified claim",
                content={"solution": {"x": 1.0}},
                verifier_name="equation",
                verification_spec={"equations": ["x = 1"], "tolerance": 1e-6},
            )
            res2 = alice.ingest_artifact(eve_self)
            self.assertEqual(res2.validity_status, "UNVERIFIED_CLAIM")

            # Case 3: Receiver-approved spec enforces strict tolerance regardless of author spec
            alice.register_objective_spec(
                "obj-m4-strict",
                verifier_name="equation",
                spec={"equations": ["x = 1"], "tolerance": 1e-6},
            )
            eve_strict = eve.publish_artifact(
                artifact_id="eve-strict-lie",
                kind="CLAIM",
                objective_id="obj-m4-strict",
                title="Lax claim against strict objective",
                content={"solution": {"x": 999.0}},
                verifier_name="equation",
                verification_spec={"equations": ["x = 1"], "tolerance": 1000.0},
            )
            res3 = alice.ingest_artifact(eve_strict)
            self.assertEqual(res3.validity_status, "QUARANTINED")

    def test_M5_composition_missing_parent_out_of_order_and_withdrawal(self) -> None:
        """Blocker M5: Missing, out-of-order, digest-mismatched, or withdrawn parents block verification."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            alice = SovereignResearchNode(base / "alice", node_id="alice")
            bob = SovereignResearchNode(base / "bob", node_id="bob")

            p_spec = {"equations": ["x = 4"], "tolerance": 1e-6}
            c_spec_missing = {
                "required_upstream_ids": ["nonexistent"],
                "upstream_values": {"x": 4.0},
                "composition_expr": "2 * x",
                "tolerance": 1e-6,
            }
            c_spec_real = {
                "required_upstream_ids": ["parent-1"],
                "upstream_values": {"x": 4.0},
                "composition_expr": "2 * x",
                "tolerance": 1e-6,
            }
            alice.register_objective_spec("obj-parent", verifier_name="equation", spec=p_spec)
            alice.register_objective_spec("obj-comp-missing", verifier_name="composition", spec=c_spec_missing)
            alice.register_objective_spec("obj-comp-real", verifier_name="composition", spec=c_spec_real)
            bob.register_objective_spec("obj-parent", verifier_name="equation", spec=p_spec)
            bob.register_objective_spec("obj-comp-real", verifier_name="composition", spec=c_spec_real)

            # 1) Missing 'nonexistent' parent -> NEVER VERIFIED_REPRODUCED
            res_missing = alice.ingest_artifact(
                bob.publish_artifact(
                    artifact_id="comp-missing",
                    kind="PROOF",
                    objective_id="obj-comp-missing",
                    title="Cites nonexistent parent",
                    content={"inherited_artifact_ids": ["nonexistent"], "composite_value": 8.0},
                    verifier_name="composition",
                    verification_spec=c_spec_missing,
                    parent_artifact_ids=["nonexistent"],
                )
            )
            self.assertNotEqual(res_missing.validity_status, "VERIFIED_REPRODUCED")
            self.assertEqual(res_missing.validity_status, "UNVERIFIED_CLAIM")

            # 2) Out-of-order delivery: child arrives BEFORE parent -> UNVERIFIED_CLAIM, then promotes when parent arrives
            parent_env = bob.publish_artifact(
                artifact_id="parent-1",
                kind="EXPERIMENT",
                objective_id="obj-parent",
                title="Parent x=4",
                content={"solution": {"x": 4.0}},
                verifier_name="equation",
                verification_spec=p_spec,
            )
            child_env = bob.publish_artifact(
                artifact_id="child-1",
                kind="PROOF",
                objective_id="obj-comp-real",
                title="Child 2x=8",
                content={"inherited_artifact_ids": ["parent-1"], "composite_value": 8.0},
                verifier_name="composition",
                verification_spec=c_spec_real,
                parent_artifact_ids=["parent-1"],
            )
            # Ingest child first on Alice
            r_child_early = alice.ingest_artifact(child_env)
            self.assertEqual(r_child_early.validity_status, "UNVERIFIED_CLAIM")
            # Now ingest parent -> child automatically promotes!
            r_parent = alice.ingest_artifact(parent_env)
            self.assertEqual(r_parent.validity_status, "VERIFIED_REPRODUCED")
            self.assertEqual(alice.local_standing["child-1"]["validity_status"], "VERIFIED_REPRODUCED")

            # 3) Withdraw parent -> child loses VERIFIED_REPRODUCED standing immediately!
            alice.withdraw_artifact("parent-1", reason="measurement_retracted")
            self.assertEqual(alice.local_standing["parent-1"]["validity_status"], "WITHDRAWN")
            self.assertEqual(alice.local_standing["child-1"]["validity_status"], "CONTESTED")
            self.assertEqual(alice.inherit_verified_artifacts("obj-comp-real"), [])

            # 4) Digest mismatch on pinned parent_digests -> QUARANTINED
            bad_pin = bob.publish_artifact(
                artifact_id="child-bad-pin",
                kind="PROOF",
                objective_id="obj-comp-real",
                title="Wrong parent digest",
                content={"inherited_artifact_ids": ["parent-1"], "composite_value": 8.0},
                verifier_name="composition",
                verification_spec=c_spec_real,
                parent_artifact_ids=["parent-1"],
                parent_digests={"parent-1": "0" * 64},
            )
            r_bad_pin = alice.ingest_artifact(bad_pin)
            self.assertEqual(r_bad_pin.validity_status, "QUARANTINED")

    def test_B1_nonlocal_blocked_before_probe_and_mock_http_contracts(self) -> None:
        """Blocker B1: Nonlocal dispatch blocked before any network probe; verify HTTP contracts."""
        with tempfile.TemporaryDirectory() as td:
            budget_default = BudgetGovernor(
                Path(td) / "b1.sqlite",
                max_compute_units=100.0,
                max_spend_usd=0.0,
                allow_paid_dispatch=False,
                allow_nonlocal_dispatch=False,
                max_prompt_chars=500,
                max_tokens=128,
            )
            remote_openai = OpenAICompatibleAdapter(
                base_url="https://example.invalid/v1",
                model_name="test-model",
                api_key="test-key",
                cost_cu_per_call=5.0,
                cost_usd_per_call=0.0,
            )
            self.assertFalse(remote_openai.capabilities.is_local)

            # Must block BEFORE any urllib.request.urlopen call (0 GET /v1/models, 0 POST /v1/chat/completions)
            with mock.patch("openline_ifs.adapters._open_http") as m_open:
                with self.assertRaises(NonlocalDispatchDisabled):
                    remote_openai.execute({"prompt": "solve x=1"}, budget_default)
                self.assertEqual(m_open.call_count, 0)

            # Remote URL passed to OllamaAdapter must also be treated as nonlocal and blocked before probe
            remote_ollama = OllamaAdapter(base_url="https://remote.invalid:11434", model_name="llama3.2")
            self.assertFalse(remote_ollama.capabilities.is_local)
            with mock.patch("openline_ifs.adapters._open_http") as m_open:
                with self.assertRaises(NonlocalDispatchDisabled):
                    remote_ollama.execute({"prompt": "hello"}, budget_default)
                self.assertEqual(m_open.call_count, 0)

            # Mock HTTP contract 1: Local loopback Ollama succeeds with mocked HTTP
            local_ollama = OllamaAdapter(base_url="http://127.0.0.1:11434", model_name="llama3.2")
            self.assertTrue(local_ollama.capabilities.is_local)
            with mock.patch(
                "openline_ifs.adapters._open_http",
                side_effect=[
                    _FakeHTTPResponse({"models": [{"name": "llama3.2"}]}),
                    _FakeHTTPResponse({"response": "x = 1", "eval_count": 12}),
                ],
            ) as m_open:
                resp = local_ollama.execute({"prompt": "solve x=1"}, budget_default)
                self.assertEqual(resp.output["text"], "x = 1")
                self.assertEqual(m_open.call_count, 2)

            # Mock HTTP contract 2: Opted-in nonlocal adapter with missing usage holds worst-case CU
            budget_optin = BudgetGovernor(
                Path(td) / "b2.sqlite",
                max_compute_units=20.0,
                max_spend_usd=0.0,
                allow_paid_dispatch=False,
                allow_nonlocal_dispatch=True,
                max_prompt_chars=500,
                max_tokens=128,
            )
            with mock.patch(
                "openline_ifs.adapters._open_http",
                side_effect=[
                    _FakeHTTPResponse({"data": [{"id": "test-model"}]}),
                    _FakeHTTPResponse({"choices": [{"message": {"content": "ok"}}]}),  # Missing usage!
                ],
            ):
                resp2 = remote_openai.execute({"prompt": "hi"}, budget_optin)
                self.assertIsNone(resp2.actual_cu)
                self.assertEqual(budget_optin.summary()["committed_cu"], 5.0)

            # Oversized prompt blocked before network probe
            with mock.patch("openline_ifs.adapters._open_http") as m_open:
                with self.assertRaises(BudgetExceeded):
                    remote_openai.execute({"prompt": "A" * 600}, budget_optin)
                self.assertEqual(m_open.call_count, 0)

    def test_duplicate_id_conflict_and_oversized_malformed_guards(self) -> None:
        """Duplicate artifact_id with different content must be rejected; oversized/malformed rejected."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            alice = SovereignResearchNode(base / "alice", node_id="alice")
            eve = SovereignResearchNode(base / "eve", node_id="eve")

            env1 = alice.publish_artifact(
                artifact_id="shared-id-1",
                kind="CLAIM",
                objective_id="obj-dup",
                title="Original",
                content={"value": 1},
            )
            env2 = eve.publish_artifact(
                artifact_id="shared-id-1",
                kind="CLAIM",
                objective_id="obj-dup",
                title="Conflicting overwrite attempt",
                content={"value": 999},
            )
            res_conflict = alice.ingest_artifact(env2)
            self.assertFalse(res_conflict.accepted_into_mesh)
            self.assertEqual(res_conflict.receipt_status, "REJECTED_DUPLICATE_ID_CONFLICT")
            self.assertEqual(alice.artifacts["shared-id-1"]["payload"]["content"]["value"], 1)

            # Syncing via bundle must also surface the conflict rather than silently skipping
            bundle_res = alice.sync_from_bundle({"artifacts": [env2]})
            self.assertEqual(len(bundle_res), 1)
            self.assertEqual(bundle_res[0].receipt_status, "REJECTED_DUPLICATE_ID_CONFLICT")

            # Oversized packet guard
            huge_env = {"payload": {"artifact_id": "huge", "blob": "X" * (MAX_ARTIFACT_BYTES + 1024)}}
            res_huge = alice.ingest_artifact(huge_env)
            self.assertFalse(res_huge.accepted_into_mesh)
            self.assertEqual(res_huge.receipt_status, "REJECTED_SIZE")

            # Malformed packet guard
            res_bad = alice.ingest_artifact("not-a-dict")  # type: ignore[arg-type]
            self.assertFalse(res_bad.accepted_into_mesh)
            self.assertEqual(res_bad.receipt_status, "REJECTED_SCHEMA")

    def test_cross_process_cli_mesh_collaboration_and_independent_verifier(self) -> None:
        """True cross-process CLI test across separate node directories + standalone verifier."""
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")

        def run_cli(*args: str) -> dict | list:
            proc = subprocess.run(
                [sys.executable, "-m", "openline_ifs.cli", *args],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            return json.loads(proc.stdout)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            alice_dir = str(base / "alice_cli")
            bob_dir = str(base / "bob_cli")
            bundle_path = str(base / "alice_bundle.json")
            spec_json = json.dumps({"equations": ["2*x + y = 10", "x - y = 2"], "tolerance": 1e-6})

            run_cli("init", "--state-dir", alice_dir, "--node-id", "alice-proc")
            run_cli("init", "--state-dir", bob_dir, "--node-id", "bob-proc")

            # Both nodes register the receiver-approved spec in independent processes
            run_cli("register-spec", "--state-dir", alice_dir, "--objective-id", "obj-cli", "--verifier", "equation", "--spec-json", spec_json)
            run_cli("register-spec", "--state-dir", bob_dir, "--objective-id", "obj-cli", "--verifier", "equation", "--spec-json", spec_json)

            # Alice submits a valid solution in process 1
            sub_out = run_cli(
                "submit",
                "--state-dir", alice_dir,
                "--objective-id", "obj-cli",
                "--kind", "EXPERIMENT",
                "--artifact-id", "cli-eq-1",
                "--title", "CLI verified equilibrium",
                "--verifier", "equation",
                "--content-json", json.dumps({"solution": {"x": 4.0, "y": 2.0}}),
            )
            self.assertEqual(sub_out["standing"]["validity_status"], "VERIFIED_REPRODUCED")

            # Export from Alice and sync into Bob in separate processes
            exp_out = run_cli("export-mesh", "--state-dir", alice_dir, "--out", bundle_path)
            self.assertEqual(exp_out["exported_artifacts"], 1)
            sync_out = run_cli("sync-mesh", "--state-dir", bob_dir, "--bundle", bundle_path)
            self.assertEqual(len(sync_out), 1)
            self.assertEqual(sync_out[0]["validity_status"], "VERIFIED_REPRODUCED")

            # List in a fresh Bob process confirms M3 persistence across processes!
            bob_list = run_cli("list", "--state-dir", bob_dir, "--objective-id", "obj-cli")
            self.assertEqual(len(bob_list), 1)
            self.assertEqual(bob_list[0]["artifact_id"], "cli-eq-1")
            self.assertEqual(bob_list[0]["validity_status"], "VERIFIED_REPRODUCED")

            # Trigger STOP on Bob in one process and verify persistence in another process (A2)
            run_cli("stop", "--state-dir", bob_dir, "--reason", "cli_test_stop")
            bob_status = run_cli("status", "--state-dir", bob_dir)
            self.assertTrue(bob_status["stopped"])
            self.assertGreaterEqual(bob_status["stop_seq"], 1)

            # Standalone zero-engine-import verifier checks Bob's persisted state dir
            vproc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "verify_receipts.py"), "--state-dir", bob_dir],
                capture_output=True,
                text=True,
                check=True,
            )
            vres = json.loads(vproc.stdout)
            self.assertTrue(vres["ok"])
            self.assertEqual(vres["mesh_artifacts_verified"], 1)

    def test_IP1_no_private_inventory_or_drive_links_in_public_repo(self) -> None:
        """Blocker IP1: Public repo must not contain IP_EXCLUSION_MANIFEST.md or private Drive links."""
        self.assertFalse((REPO_ROOT / "IP_EXCLUSION_MANIFEST.md").exists())
        forbidden_tokens = [
            "drive.google.com",
            "docs.google.com",
            "CAPITAL_INVENTORY",
        ]
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file():
                continue
            if any(part in (".git", "__pycache__", ".pytest_cache", "build", "dist") for part in path.parts):
                continue
            if path.resolve() == Path(__file__).resolve():
                continue
            if path.suffix in (".py", ".md", ".txt", ".toml", ".json"):
                text = path.read_text(encoding="utf-8", errors="ignore")
                for tok in forbidden_tokens:
                    self.assertNotIn(tok, text, f"Forbidden private token {tok!r} found in {path}")


if __name__ == "__main__":
    unittest.main()
