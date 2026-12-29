import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
from decide import main as decide  # noqa: E402
from plan_lookups import main as plan  # noqa: E402

FILE = {"type": "hash", "value": "a" * 64, "source": "file"}
URL = {"type": "url", "value": "http://x.example.com/", "source": "content"}
HOST = {"type": "domain", "value": "x.example.com", "source": "content"}
CLEAN = {"malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 5}


def vt(i, code=200, **stats):
    return {"i": i, "status_code": code, "stats": {**CLEAN, **stats} if code == 200 else None}


def uh(i, query="no_results", **extra):
    return {"i": i, "status_code": 200, "query_status": query, **extra}


def run(vts, uhs=None, items=(FILE, URL), complete=True, readable=True):
    items = list(items)
    uhs = uhs if uhs is not None else [uh(i) for i in range(len(items))]
    got = decide(items, plan(items, "live"), vts, uhs, complete, readable)
    return got["route"], got["verdict"], got


class Rules(unittest.TestCase):
    def test_all_known_clean_gets_a_second_look_before_benign(self):
        path, verdict, got = run([vt(0, 404), vt(1)])[:3]
        self.assertEqual((path, verdict, got["rules_clear"]), ("agent", "needs_review", True))
        self.assertIn("needs-review", got["tags"])
        self.assertFalse(run([vt(0, 404), vt(1, 404)])[2]["rules_clear"])

    def test_unknown_indicator_goes_to_agent(self):
        self.assertEqual(run([vt(0), vt(1, 404)])[:2], ("agent", "needs_review"))

    def test_unscored_report_is_unknown(self):
        self.assertEqual(run([vt(0), vt(1, harmless=0, undetected=0)])[0], "agent")

    def test_detections_never_benign(self):
        for n in range(1, 100):
            route, verdict, got = run([vt(0, 404), vt(1, malicious=n)])
            self.assertNotEqual(verdict, "benign")
            self.assertEqual(route, "rule" if n >= 10 else "agent")
            self.assertEqual(got["benign_allowed"], n < 3)

    def test_file_hash_detection_blocks_benign(self):
        self.assertEqual(run([vt(0, malicious=1), vt(1)])[0], "agent")

    def test_incomplete_blocks_benign(self):
        self.assertEqual(run([vt(0), vt(1)], complete=False)[0], "agent")

    def test_missing_failed_or_limited_lookup_needs_person(self):
        for answers in ([vt(0)], [vt(0), vt(1, 429)], [vt(0), vt(1, 500)], None,
                        [vt(0), {"error": "x"}]):
            self.assertEqual(run(answers)[:2], ("person", "needs_review"))
        self.assertEqual(run([vt(0), vt(1)], [uh(0)])[:2], ("person", "needs_review"))

    def test_no_indicators_or_unreadable_needs_person(self):
        self.assertEqual(run([vt(0)], items=[FILE])[0], "person")
        self.assertEqual(run([vt(0), vt(1)], readable=False)[0], "person")

    def test_strong_evidence_wins_over_a_failed_lookup(self):
        self.assertEqual(run([vt(0, 500), vt(1, malicious=40)])[:2], ("rule", "malicious"))

    def test_urlhaus_exact_match_settles_but_host_does_not(self):
        listed = [uh(0), uh(1, "ok", url_status="online")]
        self.assertEqual(run([vt(0), vt(1)], listed)[:2], ("rule", "malicious"))
        self.assertEqual(run([vt(0), vt(1)], listed, items=(FILE, HOST))[0], "agent")


class Plan(unittest.TestCase):
    def test_mock_sends_nothing_and_is_labelled(self):
        rows = [{"key": f"virustotal|url|{URL['value']}", "result": {"status": "known", **CLEAN}}]
        got = plan([FILE, URL], "mock", [], rows)
        self.assertEqual((got["vt_queue"], got["uh_queue"]), ([], []))
        self.assertTrue(all(r["from"] == "mock" for r in got["ready"]))
        result = decide([FILE, URL], got, None, None, True, True)
        self.assertIn("mock-data", result["tags"])
        self.assertTrue(result["comment"].startswith("**MOCK DATA"))
        self.assertEqual(result["new_cache_rows"], [])

    def test_live_never_uses_mock_rows(self):
        rows = [{"key": f"virustotal|url|{URL['value']}", "result": {"status": "known", **CLEAN}}]
        self.assertEqual(len(plan([FILE, URL], "live", [], rows)["vt_queue"]), 2)

    def test_cache_hit_is_not_sent_again(self):
        rows = [{"key": f"virustotal|url|{URL['value']}", "result": {"status": "unknown"}}]
        self.assertEqual([q["i"] for q in plan([FILE, URL], "live", rows)["vt_queue"]], [0])

    def test_failed_lookups_are_not_cached(self):
        rows = run([vt(0), vt(1, 429)])[2]["new_cache_rows"]
        self.assertFalse([r for r in rows if r["key"].startswith("virustotal|url")])

    def test_bad_mode_and_unsupported_values(self):
        with self.assertRaises(ValueError):
            plan([FILE], "Mock")
        sha1 = {"type": "hash", "value": "b" * 40, "source": "content"}
        self.assertEqual(plan([sha1], "live")["uh_queue"], [])

    def test_requests_only_go_to_the_two_services(self):
        odd = {"type": "url", "value": "http://e.example/?a=../../x@y#z", "source": "content"}
        got = plan([FILE, odd, HOST], "live")
        for q in got["vt_queue"]:
            self.assertTrue(q["url"].startswith("https://www.virustotal.com/api/v3/"))
        for q in got["uh_queue"]:
            self.assertTrue(q["url"].startswith("https://urlhaus-api.abuse.ch/v1/"))


if __name__ == "__main__":
    unittest.main()
