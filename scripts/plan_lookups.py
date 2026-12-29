"""Stage 4 planning: decide which lookups to send and which are already answered.

Runs inside core.script.run_python with no network. It never sees an API key.
Mock mode sends nothing: every answer comes from the mock_lookups table.
"""
import base64
import re
from urllib.parse import quote

VT = "https://www.virustotal.com/api/v3"
UH = "https://urlhaus-api.abuse.ch/v1"
MAX_REQUEST_URL = 2000


def vt_url(kind, value):
    if kind == "url":
        return f"{VT}/urls/{base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')}"
    path = {"hash": "files", "domain": "domains", "ip": "ip_addresses"}[kind]
    return f"{VT}/{path}/{quote(value, safe='')}"


def urlhaus_request(kind, value):
    """Return (url, form), or None when URLhaus cannot search for this value."""
    if kind == "url":
        return f"{UH}/url/", {"url": value}
    if kind == "domain" or (kind == "ip" and ":" not in value):
        return f"{UH}/host/", {"host": value}
    if kind == "hash" and re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{32}", value):
        return f"{UH}/payload/", {"sha256_hash" if len(value) == 64 else "md5_hash": value}
    return None


def main(indicators, mode, cached_rows=None, mock_rows=None):
    if mode not in ("live", "mock"):
        raise ValueError("Lookup mode must be live or mock")
    rows = {r["key"]: r["result"] for r in (mock_rows if mode == "mock" else cached_rows) or []}
    ready, vt_queue, uh_queue = [], [], []
    for i, item in enumerate(indicators):
        kind, value = item["type"], item["value"]
        for service in ("virustotal", "urlhaus"):
            key = f"{service}|{kind}|{value}"
            base = {"i": i, "service": service, "key": key}
            request = vt_url(kind, value) if service == "virustotal" else urlhaus_request(kind, value)
            if request is None:
                ready.append({**base, "status": "unsupported", "from": mode})
            elif key in rows:
                ready.append({**rows[key], **base, "from": "mock" if mode == "mock" else "cache"})
            elif mode == "mock":
                missing = "unknown" if service == "virustotal" else "not_listed"
                ready.append({**base, "status": missing, "from": "mock"})
            elif service == "virustotal":
                if len(request) > MAX_REQUEST_URL:
                    ready.append({**base, "status": "error", "reason": "address too long", "from": "live"})
                else:
                    vt_queue.append({"i": i, "url": request})
            else:
                uh_queue.append({"i": i, "url": request[0], "form": request[1]})
    return {"mode": mode, "ready": ready, "vt_queue": vt_queue, "uh_queue": uh_queue}
