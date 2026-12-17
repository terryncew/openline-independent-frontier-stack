"""Tests for Ed25519 identity, receipt signing, and standalone zero-engine verifier."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from openline_ifs.crypto import SovereignIdentity, build_receipt, sha256_hex, verify_envelope
from openline_ifs.store import ResearchStore

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestCryptoAndReceipts(unittest.TestCase):
    def test_identity_save_load_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "id.json"
            ident = SovereignIdentity.generate(node_id="alice")
            ident.save(p)
            loaded = SovereignIdentity.load(p)
            self.assertEqual(ident.node_id, loaded.node_id)
            self.assertEqual(ident.public_hex, loaded.public_hex)

    def test_receipt_verify_and_tamper_rejection(self) -> None:
        ident = SovereignIdentity.generate(node_id="bob")
        rcpt = build_receipt(
            ident,
            operation="accept_artifact",
            status="ACCEPTED",
            subject_id="art-1",
            content_sha256=sha256_hex({"x": 42}),
            epoch_id="epoch-1",
        )
        ok, reason, meta = verify_envelope(rcpt, expected_pub=ident.public_hex)
        self.assertTrue(ok, reason)
        self.assertEqual(meta["operation"], "accept_artifact")

        # Tamper payload -> must fail closed
        tampered = copy.deepcopy(rcpt)
        tampered["payload"]["status"] = "FORGED"
        ok2, reason2, _ = verify_envelope(tampered)
        self.assertFalse(ok2)
        self.assertEqual(reason2, "payload_sha256_mismatch")

        # Recompute digest without valid private key -> signature must fail closed
        tampered["payload_sha256"] = sha256_hex(tampered["payload"])
        ok3, reason3, _ = verify_envelope(tampered)
        self.assertFalse(ok3)
        self.assertTrue(reason3.startswith("ed25519_signature_invalid"))

    def test_standalone_zero_engine_verifier_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = ResearchStore(td)
            proj = store.create_project(title="Test", objective="Verify receipts")
            store.record_verified_artifact(
                project_id=proj["project_id"],
                artifact_id="a1",
                kind="EXPERIMENT",
                title="Exp 1",
                content={"val": 1},
                verification={"verified": True},
                epoch_id="epoch-1",
            )
            bundle = store.export_portable_bundle(proj["project_id"])
            bundle_path = Path(td) / "bundle.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

            # Verify read-only SQLite state directory
            r1 = subprocess.run(
                [sys.executable, str(REPO_ROOT / "verify_receipts.py"), "--state-dir", td],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            out1 = json.loads(r1.stdout)
            self.assertTrue(out1["ok"])
            self.assertGreaterEqual(out1["receipts_verified"], 3)

            # Verify exported portable bundle
            r2 = subprocess.run(
                [sys.executable, str(REPO_ROOT / "verify_receipts.py"), "--portable-bundle", str(bundle_path)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            self.assertTrue(json.loads(r2.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
