"""Stage 8: apply a person's decision on one case waiting for approval.

Runs inside core.script.run_python with no network. Only a change that a signed-in
person made directly on the case counts. Workflows, agents and MCP clients cannot
approve, even when they run with that person's account.
"""
BLOCK_AT = 3   # malicious detections before an indicator is proposed for blocking
WAITING = "awaiting-approval"
NEXT = "**Next step:** "   # line written by summarize.py


def defang(value):
    return value.replace("`", "%60").replace("http", "hxxp", 1).replace(".", "[.]")[:200]


def field(case, name):
    fields = case.get("fields") or {}
    if isinstance(fields, list):
        fields = {f.get("id"): f.get("value") for f in fields}
    return fields.get(name)


def to_block(evidence):
    """Indicators with enough detections, or listed by URLhaus as an exact match."""
    found = {}
    for e in evidence:
        if e.get("malicious", 0) >= BLOCK_AT:
            why = f"{e['ref']}: {e['malicious']} malicious detections"
        elif e["status"] == "listed" and e["type"] in ("url", "hash"):
            why = f"{e['ref']}: listed on URLhaus"
        else:
            continue
        item = found.setdefault(e["value"], {"type": e["type"], "why": []})
        item["why"].append(why)
    return found


def with_outcome(case, outcome):
    """Replace the next step in the case summary with what the person decided."""
    return "\n".join(NEXT + outcome if line.startswith(NEXT) else line
                     for line in (case.get("description") or "").split("\n"))


def last_change(events):
    """Return (event, new value) for the newest change of the decision."""
    last = (None, None)
    for event in sorted(events, key=lambda e: e.get("created_at") or ""):
        for change in event.get("changes") or []:
            if change.get("field") == "human_decision":
                last = (event, change.get("new"))
    return last


def person_behind(event):
    """Return the ID of the person who made this change directly, or None."""
    actor = (event or {}).get("actor") or {}
    if actor.get("actor_type") != "user" or actor.get("via") is not None:
        return None
    return actor.get("actor_id")


def main(case, events):
    events = events["events"] if isinstance(events, dict) else events
    keep = {"action": "wait", "rows": [], "comment": None, "fields": {}, "tags": [], "status": None,
            "description": None}   # None leaves the case summary as it is
    tags = [t["ref"] for t in case.get("tags") or []]
    decision = field(case, "human_decision")
    if WAITING not in tags or decision == "pending":
        return keep
    lookup = (case.get("payload") or {}).get("lookup") or {}
    blocks = to_block(lookup.get("evidence") or [])
    listing = [f"- {b['type']} `{defang(v)}` ({'; '.join(b['why'])})" for v, b in blocks.items()] \
        or ["- nothing: no indicator has enough evidence to block"]
    keep.update(tags=tags, status=case.get("status"))

    if decision not in ("approve", "reject"):
        return {**keep, "action": "ask", "fields": {"human_decision": "pending"}, "comment": "\n".join(
            [f"**Approval needed** for the verdict: {field(case, 'triage_verdict')}", "",
             "Approving adds these to the blocklist table:", "", *listing, "",
             "Set **Human decision** on this case to approve or reject. "
             "It is picked up within about a minute."])}

    event, value = last_change(events)
    if event and value != decision:   # changed while this run was reading the case
        return {**keep, "action": "wait"}
    person = person_behind(event)
    if not person:
        return {**keep, "action": "refuse", "fields": {"human_decision": "pending"}, "comment":
                "**Decision ignored:** it was not set by a person on the case page. "
                "The case is still waiting for approval."}

    tags = [t for t in tags if t not in (WAITING, "needs-review")]
    if decision == "reject":
        return {**keep, "action": "reject", "tags": tags + ["rejected"], "status": "in_progress",
                "description": with_outcome(case, "Rejected by a person. Set the right label."),
                "comment": "**Rejected by a person.** Nothing was blocked. The case stays open."}
    mode = lookup.get("mode") or "unknown"
    rows = [{"indicator": v, "indicator_type": b["type"], "evidence": "; ".join(b["why"]),
             "case_ref": case["short_id"], "approved_by": person, "mode": mode}
            for v, b in blocks.items()]
    return {**keep, "action": "approve", "rows": rows, "tags": tags + ["approved"],
            "status": "resolved",
            "description": with_outcome(case, "None. Approved by a person."), "comment": "\n".join(
                ["**Approved by a person.** Added to the blocklist table:", "", *listing])}
