#!/usr/bin/env python3
"""Post fixtures to the Tracecat webhook.

The webhook URL contains a secret. It is read from TRACECAT_WEBHOOK_URL or
from secrets/webhook_url, which git ignores, and is never printed.
"""
import argparse
import base64
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def webhook_url():
    url = os.environ.get("TRACECAT_WEBHOOK_URL")
    path = ROOT / "secrets" / "webhook_url"
    if not url and path.exists():
        url = path.read_text().strip()
    if not url:
        raise SystemExit("Set TRACECAT_WEBHOOK_URL or create secrets/webhook_url")
    return url


def post(url, name, data):
    body = json.dumps(
        {"file_name": name, "content_base64": base64.b64encode(data).decode()}
    ).encode()
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, response.read(300).decode(errors="replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(300).decode(errors="replace")
    except urllib.error.URLError as error:
        return 0, str(error.reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", type=Path, help="default: all fixtures")
    parser.add_argument("--size-tests", action="store_true",
                        help="also post files at and just over the 5 MB limit")
    parser.add_argument("--interval", type=float, default=0,
                        help="seconds between files; use about 60 with live lookups")
    parser.add_argument("--draft", action="store_true",
                        help="run the unpublished draft instead of the published version")
    args = parser.parse_args()
    files = args.files or sorted(
        p for p in (ROOT / "fixtures").iterdir() if p.suffix != ".json"
    )
    jobs = [(p.name, p.read_bytes()) for p in files]
    if args.size_tests:
        limit = 5 * 1024 * 1024
        jobs += [("at_limit.txt", b"a" * limit), ("over_limit.txt", b"a" * (limit + 1))]
    url, failed = webhook_url() + ("/draft" if args.draft else ""), False
    for number, (name, data) in enumerate(jobs):
        if number:
            time.sleep(args.interval)
        status, text = post(url, name, data)
        failed |= not 200 <= status < 300
        print(f"{name}: HTTP {status} {text}")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
