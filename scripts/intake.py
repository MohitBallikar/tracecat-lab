"""Stage 1 intake: hash, size limit and content-based type check.

Runs inside core.script.run_python. Standard library only.
The file is untrusted: it is decoded and inspected, never executed or rendered.
"""
import base64
import binascii
import hashlib
import re

MAX_BYTES = 5 * 1024 * 1024
MIME = {"txt": "text/plain", "eml": "message/rfc822", "pdf": "application/pdf"}
HEADER = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):")
MARKUP = ("<!doctype", "<html", "<script", "<svg", "<?xml", "<?php", "#!", "{\\rtf")


def detect_type(data):
    """Return txt, eml, pdf or None from content alone, ignoring the name."""
    if data.startswith(b"%PDF-"):
        return "pdf"
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    if any(ord(c) < 32 and c not in "\t\n\r\f" for c in text):
        return None
    if text.lstrip().lower().startswith(MARKUP):
        return None
    names = set()
    for line in text.splitlines():
        if not line:
            break
        if line[0] in " \t" and names:
            continue
        match = HEADER.match(line)
        if not match:
            names = set()
            break
        names.add(match.group(1).lower())
    if "from" in names and names & {"to", "subject", "date", "message-id"}:
        return "eml"
    return "txt"


def safe_name(name, kind):
    """Reduce an untrusted name to plain characters and a matching extension."""
    base = re.split(r"[\\/]", name if isinstance(name, str) else "")[-1]
    stem = base.rsplit(".", 1)[0] if "." in base else base
    stem = re.sub(r"[^A-Za-z0-9_-]+", "_", stem).strip("_")[:80] or "unnamed"
    return f"{stem}.{kind}" if kind else stem


def main(file_name=None, content_base64=None):
    result = {
        "accepted": False,
        "reason": "",
        "sha256": None,
        "size_bytes": None,
        "file_type": None,
        "content_type": None,
        "file_name": safe_name(file_name, None),
    }

    def reject(reason):
        result["reason"] = reason
        return result

    if not isinstance(content_base64, str) or not content_base64:
        return reject("No file content was supplied")
    try:
        data = base64.b64decode(content_base64, validate=True)
    except (binascii.Error, ValueError):
        return reject("File content is not valid base64")
    if not data:
        return reject("File is empty")

    result["sha256"] = hashlib.sha256(data).hexdigest()
    result["size_bytes"] = len(data)
    if len(data) > MAX_BYTES:
        return reject(f"File is larger than the {MAX_BYTES} byte limit")
    kind = detect_type(data)
    if kind is None:
        return reject("Content is not TXT, EML or PDF")

    result.update(
        accepted=True,
        reason="Passed intake checks",
        file_type=kind,
        content_type=MIME[kind],
        file_name=safe_name(file_name, kind),
    )
    return result
