"""Final step: put a short summary at the top of the case and set its priority.

Runs inside core.script.run_python with no network. Text from the agent or the
file is made safe to show before it is used.
"""
import re

BLOCK_AT = 3   # keep equal to BLOCK_AT in approval.py
LABEL = {"malicious": "🔴 Malicious", "suspicious": "🟠 Suspicious",
         "needs_review": "🟡 Needs review", "benign": "🟢 Benign"}
PRIORITY = {"malicious": "high", "suspicious": "medium", "needs_review": "medium", "benign": "low"}
DECIDER = {"rule": "fixed rules, no AI", "agent": "AI agent, checked by code",
           "person": "nobody yet, a person is needed"}


def plain(text):
    text = re.sub(r"\s+", " ", str(text))
    text = re.sub(r"http", "hxxp", text, flags=re.I)
    text = re.sub(r"(?<=\w)\.(?=\w)", "[.]", text)
    return re.sub(r"[`*_<>()!#|\\@]", " ", text).strip()[:300]


def would_block(evidence):
    found = []
    for e in evidence:
        if e.get("malicious", 0) >= BLOCK_AT or (
                e["status"] == "listed" and e["type"] in ("url", "hash")):
            if e["value"] not in found:
                found.append(e["value"])
    return found


def main(intake, decision, check=None, answer=None):
    route, verdict, reason = decision["route"], decision["verdict"], decision["reason"]
    confidence, decider = None, DECIDER[route]
    if route == "agent":
        if not check:
            verdict, reason = "needs_review", "The agent stage did not finish"
            decider = DECIDER["person"]
        else:
            verdict = check["verdict"]
            if check["accepted"]:
                reason, confidence = answer["evidence"][0]["claim"], answer["confidence"]
                if verdict == "benign":
                    reason = decision["reason"] + ", and the agent found no concern in the text"
                    decider = "fixed rules, then a second look by the AI agent"
            else:
                reason = f"The agent's answer was not accepted: {check['reason']}"
                decider = DECIDER["person"]
    blocks = would_block(decision["evidence"]) if verdict in ("malicious", "suspicious") else []
    if verdict == "benign":
        step = "None. A person can still change the label."
    elif verdict == "needs_review":
        step = "Read the evidence in the comments and decide the label."
    elif blocks:
        step = "Set **Human decision** to approve or reject the block."
    else:
        step = "Set **Human decision** to confirm or reject the label. Nothing would be blocked."
    sure = f", {round(confidence * 100)}% confident" if confidence is not None else ""
    lines = ["**MOCK DATA: canned lookup answers**", ""] if decision["mode"] == "mock" else []
    lines += [f"## {LABEL[verdict]}", "",
              f"**Why:** {plain(reason)}", "",
              f"**Decided by:** {decider}{sure}", "",
              "**Would be blocked:** " + (", ".join(f"`{plain(v)}`" for v in blocks) or "nothing"), "",
              f"**Next step:** {step}", "", "---", "",
              f"File type {intake.get('file_type')}, {intake.get('size_bytes')} bytes, "
              f"SHA-256 `{intake.get('sha256')}`"]
    return {"description": "\n".join(lines), "priority": PRIORITY[verdict]}
