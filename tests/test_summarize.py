import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import approval  # noqa: E402
from summarize import main, would_block  # noqa: E402

INTAKE = {"file_type": "txt", "size_bytes": 5, "sha256": "ab"}
EVIDENCE = [{"ref": "vt-1", "type": "url", "value": "http://bad.example/x", "status": "known", "malicious": 6},
            {"ref": "vt-2", "type": "domain", "value": "weak.example", "status": "known", "malicious": 2},
            {"ref": "uh-3", "type": "domain", "value": "host.example", "status": "listed"},
            {"ref": "uh-4", "type": "url", "value": "http://listed.example/y", "status": "listed"}]


def decision(route="rule", verdict="malicious", evidence=EVIDENCE):
    return {"route": route, "verdict": verdict, "reason": "Rule reason", "mode": "live", "evidence": evidence}


class Summary(unittest.TestCase):
    def test_rule_paths(self):
        for verdict, priority in (("malicious", "high"), ("benign", "low"), ("needs_review", "medium")):
            got = main(INTAKE, decision(verdict=verdict))
            self.assertEqual(got["priority"], priority)
            self.assertIn("Rule reason", got["description"])

    def test_agent_paths(self):
        answer = {"confidence": 0.7, "evidence": [{"claim": "Bad [x](http://evil.example) <img> # Benign"}]}
        got = main(INTAKE, decision("agent", "needs_review"),
                   {"verdict": "suspicious", "accepted": True, "reason": None}, answer)["description"]
        self.assertIn("70% confident", got)
        for bad in ("http", "](", "<img", "# Benign"):
            self.assertNotIn(bad, got)
        got = main(INTAKE, decision("agent", "needs_review"),
                   {"verdict": "needs_review", "accepted": False, "reason": "bad"}, "junk")
        self.assertIn("not accepted", got["description"])
        got = main(INTAKE, decision("agent", "needs_review"))["description"]
        self.assertIn("did not finish", got)
        self.assertIn("nobody yet", got)
        got = main(INTAKE, decision("agent", "needs_review"),
                   {"verdict": "benign", "accepted": True, "reason": None}, answer)["description"]
        self.assertIn("second look", got)

    def test_same_block_list_as_approval(self):
        self.assertEqual(would_block(EVIDENCE), list(approval.to_block(EVIDENCE)))

    def test_outcome_replaces_next_step(self):
        case = {"description": main(INTAKE, decision())["description"]}
        got = approval.with_outcome(case, "None. Approved by a person.")
        self.assertIn("**Next step:** None. Approved", got)
        self.assertNotIn("Set **Human decision**", got)


if __name__ == "__main__":
    unittest.main()
