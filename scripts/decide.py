"""Stage 4 decision: trim lookup answers, then route the case by fixed rules.

Runs inside core.script.run_python with no network. File text is never read
here, so nothing written in a file can influence the result.
"""
CLEARLY_BAD = 10   # malicious detections that settle a case without the agent
NOT_BENIGN = 3     # malicious detections that rule out benign (project brief)
SEVERITY = {"malicious": "high", "benign": "informational", "needs_review": "unknown"}
COUNTS = ("malicious", "suspicious", "harmless", "undetected")


def trim_vt(answer):
    code, stats = answer.get("status_code"), answer.get("stats")
    if code == 404:
        return {"status": "unknown"}
    if code == 200 and isinstance(stats, dict):
        counts = {k: int(stats.get(k) or 0) for k in COUNTS}
        # A report that no engine has scored says nothing about safety.
        return {"status": "known" if sum(counts.values()) else "unknown", **counts}
    return {"status": "error", "reason": f"HTTP {code}"}


def trim_urlhaus(answer):
    code, query = answer.get("status_code"), answer.get("query_status")
    if code == 200 and query == "no_results":
        return {"status": "not_listed"}
    if code == 200 and query == "ok":
        return {"status": "listed", "url_count": int(answer.get("url_count") or 0),
                "url_status": answer.get("url_status"), "threat": answer.get("threat")}
    return {"status": "error", "reason": f"HTTP {code}, {str(query)[:40]}"}


def defang(value):
    value = value.replace("`", "%60")
    value = value.replace("http", "hxxp", 1).replace(".", "[.]") if "." in value else value
    return value if len(value) <= 200 else value[:200] + "..."


def describe(entry):
    if entry["service"] == "virustotal" and entry["status"] == "known":
        return (f"{entry['malicious']} malicious, {entry['suspicious']} suspicious, "
                f"{entry['harmless'] + entry['undetected']} with no finding")
    if entry["status"] == "listed":
        return f"listed ({entry.get('url_count') or 1} URL(s))"
    if entry["status"] == "error":
        return f"lookup failed: {entry.get('reason', 'no answer')}"
    return {"unknown": "unknown (not the same as clean)", "not_listed": "not listed",
            "unsupported": "cannot be searched here"}[entry["status"]]


def route(indicators, evidence, complete, readable):
    """Return (route, verdict, reason). Verdict is None when the agent must decide."""
    vt = [e for e in evidence if e["service"] == "virustotal"]
    uh = [e for e in evidence if e["service"] == "urlhaus"]
    worst = max((e.get("malicious", 0) for e in vt), default=0)
    # A host can be listed because of one bad page, so only exact matches settle a case.
    exact = [e for e in uh if e["status"] == "listed" and e["type"] in ("url", "hash")]
    if worst >= CLEARLY_BAD:
        return "rule", "malicious", f"An indicator has {worst} malicious detections"
    if exact:
        return "rule", "malicious", "URLhaus lists this exact URL or file"
    if not readable:
        return "person", "needs_review", "The file could not be read fully"
    if any(e["status"] == "error" for e in evidence):
        return "person", "needs_review", "At least one lookup failed"
    content = [i for i, item in enumerate(indicators) if item["source"] == "content"]
    if not content:
        return "person", "needs_review", "The file has no indicators to check"
    clean = {e["i"] for e in vt
             if e["status"] == "known" and not e["malicious"] and not e["suspicious"]}
    # The file's own hash may be unknown, but it must not have detections.
    own = [e for e in vt if indicators[e["i"]]["source"] == "file"]
    own_ok = all(e["status"] == "unknown" or e["i"] in clean for e in own)
    if (complete and own_ok and all(i in clean for i in content)
            and not any(e["status"] == "listed" for e in uh)):
        return "rule", "benign", "Every indicator is known and has no detections"
    return "agent", None, "Mixed, low or unknown results"


def main(indicators, plan, vt_answers=None, uh_answers=None, complete=False, readable=False):
    found = {(r["i"], r["service"]): r for r in plan["ready"]}
    new = []
    for service, answers, trim in (("virustotal", vt_answers, trim_vt),
                                   ("urlhaus", uh_answers, trim_urlhaus)):
        for answer in answers or []:
            if not isinstance(answer, dict) or "i" not in answer:
                continue
            i = answer["i"]
            entry = trim(answer)
            key = f"{service}|{indicators[i]['type']}|{indicators[i]['value']}"
            found[(i, service)] = {**entry, "i": i, "service": service, "key": key, "from": "live"}
            if entry["status"] != "error":
                new.append({"key": key, "result": entry})

    evidence = []
    for i, item in enumerate(indicators):
        for service, prefix in (("virustotal", "vt"), ("urlhaus", "uh")):
            entry = found.get((i, service)) or {
                "i": i, "service": service, "status": "error",
                "reason": "no answer or rate limited", "from": plan["mode"]}
            evidence.append({**{k: v for k, v in entry.items() if k != "key"},
                             "ref": f"{prefix}-{i}", "type": item["type"], "value": item["value"],
                             "own_file": item["source"] == "file"})

    path, verdict, reason = route(indicators, evidence, complete, readable)
    # The rules never read the text, so the agent takes a second look before a
    # file is called benign. Until it agrees, the case stays needs_review.
    rules_clear = verdict == "benign"
    if rules_clear:
        path, verdict = "agent", None
    worst = max((e.get("malicious", 0) for e in evidence), default=0)
    mock = plan["mode"] == "mock"
    lines = ["**MOCK DATA: these are canned answers, not real lookups**", ""] if mock else []
    lines += [f"**Lookup result: {verdict or 'waiting for the agent'}** (provisional)", "",
              f"{reason}. Decided by: {path}.", ""]
    for i, item in enumerate(indicators):
        own = " (this file)" if item["source"] == "file" else ""
        lines.append(f"- {item['type']} `{defang(item['value'])}`{own}")
        lines += [f"  - {e['ref']} {'VirusTotal' if e['service'] == 'virustotal' else 'URLhaus'}: "
                  f"{describe(e)}" for e in evidence if e["i"] == i]
    # Until the agent stage exists, a case routed to it stays with a person.
    stored = verdict or "needs_review"
    tags = ["intake-accepted", f"route-{path}"]
    tags += ["needs-review"] if stored == "needs_review" else []
    tags += ["mock-data"] if mock else []
    return {"route": path, "verdict": stored, "reason": reason, "severity": SEVERITY[stored],
            "benign_allowed": worst < NOT_BENIGN, "rules_clear": rules_clear, "mode": plan["mode"], "evidence": evidence,
            "tags": tags, "comment": "\n".join(lines), "new_cache_rows": new}
