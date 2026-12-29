import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
from approval import main  # noqa: E402

EVIDENCE = [
    {"ref": "vt-1", "type": "url", "value": "http://bad.example/x", "status": "known", "malicious": 6},
    {"ref": "uh-1", "type": "url", "value": "http://bad.example/x", "status": "listed"},
    {"ref": "vt-2", "type": "domain", "value": "weak.example", "status": "known", "malicious": 2},
    {"ref": "uh-3", "type": "domain", "value": "host.example", "status": "listed"},
]
PERSON = {"actor_type": "user", "actor_id": "u1", "via": None}


def case(decision=None, tags=("awaiting-approval", "route-agent"), evidence=EVIDENCE):
    return {"short_id": "CASE-1", "status": "new", "tags": [{"ref": t} for t in tags],
            "fields": [{"id": "human_decision", "value": decision},
                       {"id": "triage_verdict", "value": "malicious"}],
            "payload": {"lookup": {"mode": "mock", "evidence": evidence}}}


def event(new, actor=PERSON):
    return {"type": "fields_changed", "actor": actor,
            "changes": [{"field": "human_decision", "old": None, "new": new}]}


class Approval(unittest.TestCase):
    def test_new_case_asks_and_blocks_nothing(self):
        got = main(case(), [])
        self.assertEqual((got["action"], got["rows"], got["description"]), ("ask", [], None))
        self.assertIn("hxxp://bad[.]example/x", got["comment"])
        self.assertNotIn("weak", got["comment"])
        self.assertNotIn("host[.]", got["comment"])

    def test_pending_or_untagged_waits(self):
        self.assertEqual(main(case("pending"), [event("pending")])["action"], "wait")
        self.assertEqual(main(case("approve", tags=()), [event("approve")])["action"], "wait")

    def test_person_approves(self):
        got = main(case("approve"), [event("pending"), event("approve")])
        self.assertEqual(got["action"], "approve")
        self.assertEqual([r["indicator"] for r in got["rows"]], ["http://bad.example/x"])
        self.assertEqual(got["tags"], ["route-agent", "approved"])

    def test_person_rejects(self):
        got = main(case("reject"), [event("reject")])
        self.assertEqual((got["action"], got["rows"]), ("reject", []))

    def test_only_a_person_can_approve(self):
        for actor in ({**PERSON, "via": "workflow"}, {**PERSON, "via": "mcp"}, {}, None,
                      {**PERSON, "actor_type": "agent"}, {**PERSON, "actor_type": "system"}):
            got = main(case("approve"), [event("approve"), event("approve", actor)])
            self.assertEqual((got["action"], got["rows"]), ("refuse", []), actor)
        self.assertEqual(main(case("approve"), [])["action"], "refuse")
        self.assertEqual(main(case("approve"), [event("reject")])["action"], "wait")

    def test_newest_change_counts_in_any_order(self):
        old = {**event("approve"), "created_at": "2026-12-27T10:00:00Z"}
        new = {**event("approve", {**PERSON, "via": "mcp"}), "created_at": "2026-12-27T11:00:00Z"}
        for events in ([old, new], [new, old], {"events": [new, old], "users": []}):
            self.assertEqual(main(case("approve"), events)["action"], "refuse")


if __name__ == "__main__":
    unittest.main()
