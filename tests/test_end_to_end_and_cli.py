"""End-to-end tests for demo, CLI subcommands, and benchmark smoke execution."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from openline_ifs.cli import main as cli_main
from openline_ifs.demo import run_demo


class TestEndToEndAndCLI(unittest.TestCase):
    def test_full_demo_passes_zero_spend(self) -> None:
        summary = run_demo(verbose=False)
        self.assertEqual(summary["status"], "PASS")
        self.assertEqual(summary["spend_usd"], 0.0)
        self.assertTrue(summary["paid_dispatch_blocked"])
        self.assertTrue(summary["task_verified"])
        self.assertTrue(summary["old_mandate_rejected"])
        self.assertEqual(summary["checkpoints_recovered"], 1)
        self.assertEqual(summary["bob_inherited_count"], 1)
        self.assertEqual(summary["conjecture_standing_after_challenge"], "CONTESTED")
        self.assertTrue(summary["tampered_rejected"])
        self.assertTrue(summary["signed_false_claim_quarantined"])

    def test_cli_init_status_and_mesh_bundle_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d1 = str(Path(td) / "n1")
            d2 = str(Path(td) / "n2")
            bundle = str(Path(td) / "mesh.json")
            self.assertEqual(cli_main(["init", "--state-dir", d1, "--node-id", "node-one"]), 0)
            self.assertEqual(cli_main(["status", "--state-dir", d1]), 0)
            self.assertEqual(cli_main(["export-mesh", "--state-dir", d1, "--out", bundle]), 0)
            self.assertEqual(cli_main(["init", "--state-dir", d2, "--node-id", "node-two"]), 0)
            self.assertEqual(cli_main(["sync-mesh", "--state-dir", d2, "--bundle", bundle]), 0)
            self.assertEqual(cli_main(["demo", "--json"]), 0)


if __name__ == "__main__":
    unittest.main()
