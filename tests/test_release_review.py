"""Independent release-review regressions."""
import tempfile
import unittest
from pathlib import Path
from openline_ifs.mesh import SovereignResearchNode
from openline_ifs.authority import AuthorityViolation
from openline_ifs.adapters import _NoRedirect

class ReleaseReview(unittest.TestCase):
    def test_stale_authority_cannot_undo_stop(self):
        with tempfile.TemporaryDirectory() as d:
            a = SovereignResearchNode(Path(d)/"a")
            m = a.authority.issue_mandate(holder_id="old", allowed_actions=["execute_task"])
            b = SovereignResearchNode(Path(d)/"a")
            b.authority.stop()
            with self.assertRaises(AuthorityViolation):
                a.authority.check_authority(m, action="execute_task")
            current = SovereignResearchNode(Path(d)/"a")
            self.assertTrue(current.authority.stopped)
            self.assertEqual(current.authority.stop_seq, 1)

    def test_circular_and_unpinned_parents_do_not_certify(self):
        with tempfile.TemporaryDirectory() as d:
            a = SovereignResearchNode(d)
            a.register_objective_spec("obj", verifier_name="equation", spec={"equations":["x=1"]})
            kw = dict(kind="CLAIM", objective_id="obj", content={"solution":{"x":1}})
            a.publish_artifact(**kw, title="a", parent_artifact_ids=["b"], artifact_id="a")
            a.publish_artifact(**kw, title="b", parent_artifact_ids=["a"], artifact_id="b")
            for key in ("a", "b"):
                self.assertNotEqual(a.local_standing[key]["validity_status"], "VERIFIED_REPRODUCED")
            self.assertEqual(a.inherit_verified_artifacts("obj"), [])

    def test_peer_correction_does_not_erase_valid_claim(self):
        with tempfile.TemporaryDirectory() as d:
            a = SovereignResearchNode(Path(d)/"a")
            b = SovereignResearchNode(Path(d)/"b")
            spec = {"equations":["x*x=1"]}
            for node in (a,b):
                node.register_objective_spec("obj", verifier_name="equation", spec=spec)
            a.publish_artifact(kind="CLAIM", objective_id="obj", title="One root",
                               content={"solution":{"x":1}}, artifact_id="root")
            b.sync_from_peer(a)
            b.publish_correction(target_artifact_id="root", objective_id="obj", title="Other root",
                                 corrected_content={"solution":{"x":-1}})
            a.sync_from_peer(b)
            self.assertEqual(a.local_standing["root"]["validity_status"], "VERIFIED_REPRODUCED")

    def test_redirects_not_followed(self):
        self.assertIsNone(_NoRedirect().redirect_request(None,None,302,"",{}, "https://example.invalid"))

if __name__ == "__main__":
    unittest.main()
