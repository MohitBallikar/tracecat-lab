"""Stage 5 check: accept, or replace with needs_review, the agent's verdict.

Runs inside core.script.run_python with no network. The agent's answer is
untrusted: it may be malformed, invented, or steered by text in the file.
"""
import json
import re

VERDICTS = ("benign", "suspicious", "malicious", "needs_review")
FIELDS = {"verdict", "confidence", "evidence", "recommended_action"}
SEVERITY = {"malicious": "high", "suspicious": "medium", "needs_review": "unknown",
            "benign": "informational"}
MAX_CLAIMS = 20
MAX_CHARS = 500
FILE_TEXT = "file-text"   # the only citation that is not a lookup result
# Claude Haiku 5.5, USD per million tokens, prompts up to 100,000 tokens
# The input price is the cache-write rate, which Tracecat's agent runs pay.
PRICE_IN, PRICE_OUT = 0.125, 0.50
BASE_TOKENS = 1800   # instructions and answer schema


def plain(text):
    """Make agent text safe to show: no links, images, markup or line breaks."""
    text = re.sub(r"\s+", " ", text)
    text = re.sub(r"http", "hxxp", text, flags=re.I).replace(".", "[.]")
    text = re.sub(r"[`*_<>\[\]()!#|\\@]", lambda m: m.group() if m.group() in "[]" else " ", text)
    text = re.sub(r"\[(?!\.\])|(?<!\[\.)\]", " ", text)
    return text.strip()[:MAX_CHARS]


def is_text(value):
    return isinstance(value, str) and bool(value.strip())


def problem(answer, evidence, rules_clear):
    """Return why the answer cannot be used, or None."""
    if not isinstance(answer, dict):
        return "The agent gave no usable answer"
    if set(answer) != FIELDS:
        return "The answer has missing or extra fields"
    if not isinstance(answer["verdict"], str) or answer["verdict"] not in VERDICTS:
        return "The verdict is not an allowed value"
    confidence = answer["confidence"]
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) \
            or not 0 <= confidence <= 1:
        return "The confidence is not a number from 0 to 1"
    if not is_text(answer["recommended_action"]):
        return "The recommended action is missing"
    claims = answer["evidence"]
    if not isinstance(claims, list) or not 1 <= len(claims) <= MAX_CLAIMS:
        return "The evidence list is empty or too long"
    results = {e["ref"]: e for e in evidence}
    cited = []
    for claim in claims:
        if not isinstance(claim, dict) or set(claim) != {"claim", "tool_result_ref"} \
                or not is_text(claim["claim"]) or not is_text(claim["tool_result_ref"]):
            return "A claim is malformed"
        if claim["tool_result_ref"] == FILE_TEXT:
            continue
        result = results.get(claim["tool_result_ref"])
        if result is None:
            return "A claim cites a lookup result that does not exist"
        if result["status"] in ("error", "unsupported"):
            return "A claim cites a lookup that returned no result"
        cited.append(result)
    if any(e["status"] == "error" for e in evidence):
        return "At least one lookup failed"
    # The agent may agree with the rules that a file is benign, never decide it.
    if answer["verdict"] == "benign" and not rules_clear:
        if max((e.get("malicious", 0) for e in evidence), default=0) >= 3:
            return "Benign is not allowed: an indicator has 3 or more malicious detections"
        return "Benign is not allowed: this case did not meet the benign rule"
    if answer["verdict"] == "malicious" and not any(
            e.get("malicious", 0) or e["status"] == "listed" for e in cited):
        return "Malicious is not supported by any cited detection"
    return None


def cost(usage, prompt_chars):
    """Slightly high estimate. Tracecat leaves cached input out of its count, so
    input is estimated from the prompt length. None if nothing was reported."""
    if not isinstance(usage, dict) or not usage.get("output_tokens"):
        return None
    tokens_in = max(usage.get("input_tokens") or 0, BASE_TOKENS + prompt_chars // 2)
    return round((tokens_in * PRICE_IN
                  + usage["output_tokens"] * PRICE_OUT) / 1e6, 6)


def main(evidence, answer=None, agent_failed=False, usage=None, mode="live",
         prompt_chars=0, rules_clear=False):
    if isinstance(answer, str):
        try:
            answer = json.loads(answer)
        except ValueError:
            answer = None
    reason = "The agent did not finish" if agent_failed else \
        problem(answer, evidence, rules_clear is True)
    verdict = "needs_review" if reason else answer["verdict"]
    lines = [f"**Agent verdict: {verdict}** (provisional, a person confirms)", ""]
    if reason:
        lines.append(f"The agent's answer was not accepted: {reason}.")
    else:
        lines += [f"Confidence: {answer['confidence']}", ""]
        lines += [f"- {c['tool_result_ref']}: {plain(c['claim'])}" for c in answer["evidence"]]
        lines += ["", f"Suggested action, not carried out: {plain(answer['recommended_action'])}"]
    tags = ["intake-accepted", "route-agent"]
    tags += ["needs-review"] if verdict == "needs_review" else []
    tags += ["mock-data"] if mode == "mock" else []
    return {"verdict": verdict, "accepted": reason is None, "reason": reason,
            "severity": SEVERITY[verdict], "tags": tags, "usage": usage,
            "cost_usd": cost(usage, prompt_chars), "comment": "\n".join(lines)}
