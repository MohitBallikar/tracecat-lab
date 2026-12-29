"""Stage 3 extraction: text and indicators from an accepted file.

Runs inside core.script.run_python with pypdf and tldextract.
The file is untrusted: links are never followed and embedded files never opened.
"""
import base64
import hashlib
import io
import ipaddress
import re
import socket
from email import message_from_bytes, policy
from html.parser import HTMLParser
from urllib.parse import quote, urlsplit

MAX_INDICATORS = 10
MAX_TEXT = 20000
MAX_PAGES = 50
MAX_URL = 2048

INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]
INTERNAL_SUFFIXES = ("localhost", "local", "internal", "intranet", "lan", "corp",
                     "home", "home.arpa", "localdomain")
FILE_LIKE = {"zip", "mov", "sh", "py", "pl", "rs", "md", "ps", "so", "cc"}

URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.I)
DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z][a-z0-9-]{1,62}(?![A-Za-z0-9_-])", re.I)
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
IPV6_RE = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")
HASH_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9A-Za-z])", re.I)
LABEL_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")


class HTMLText(HTMLParser):
    """Collect visible text and link targets without rendering anything."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if key in ("href", "src", "action") and value:
                self.parts.append(f" {value} ")

    def handle_data(self, data):
        self.parts.append(data)


def html_to_text(markup):
    parser = HTMLText()
    parser.feed(markup)
    parser.close()
    return "".join(parser.parts)


def refang(text):
    text = re.sub(r"\bhxxp", "http", text, flags=re.I)
    text = re.sub(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)", ".", text, flags=re.I)
    return text.replace("[:]", ":").replace("[://]", "://")


def read_pdf(data):
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data), strict=False)
    if reader.is_encrypted and not reader.decrypt(""):
        raise ValueError("PDF is password protected")
    total, parts, notes = len(reader.pages), [], []
    if total > MAX_PAGES:
        notes.append(f"Only the first {MAX_PAGES} of {total} PDF pages were read")
    for page in reader.pages[:MAX_PAGES]:
        parts.append(page.extract_text() or "")
        for ref in page.get("/Annots") or []:
            action = ref.get_object().get("/A")
            uri = action.get_object().get("/URI") if action else None
            if uri:
                parts.append(str(uri))
    text = "\n".join(parts)
    if not text.strip():
        raise ValueError("PDF has no readable text or links")
    return text, [], notes


def read_eml(data):
    message = message_from_bytes(data, policy=policy.default)
    parts, hashes, notes = [], [], []
    for name in ("Subject", "From", "Reply-To", "Return-Path"):
        for value in message.get_all(name, []):
            parts.append(f"{name}: {value}")
    embedded = 0
    for part in message.walk():
        if part.is_multipart():
            continue
        kind = part.get_content_type()
        if kind in ("text/plain", "text/html") and not part.is_attachment():
            try:
                body = part.get_content()
            except (LookupError, ValueError):
                notes.append("One email part could not be decoded")
                continue
            parts.append(html_to_text(body) if kind == "text/html" else body)
        else:
            embedded += 1
            content = part.get_payload(decode=True) or b""
            if content:
                hashes.append(hashlib.sha256(content).hexdigest())
    if embedded:
        notes.append(f"{embedded} embedded file(s) were hashed but not opened")
    return "\n".join(parts), hashes, notes


def classify_ip(value):
    ip = ipaddress.ip_address(value)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    internal = any(ip.version == n.version and ip in n for n in INTERNAL_NETS)
    return ("internal" if internal else "ip"), str(ip)


def classify_host(host):
    """Return (kind, value); kind is ip, domain, internal or invalid."""
    host = host.rstrip(".").lower()
    try:
        return classify_ip(host)
    except ValueError:
        pass
    # Browsers also accept decimal, hex and octal forms of an IPv4 address.
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", host):
        try:
            return classify_ip(socket.inet_ntoa(socket.inet_aton(host)))
        except (OSError, ValueError):
            return "invalid", host
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return "invalid", host
    labels = host.split(".")
    if len(labels) == 1 or any(host == s or host.endswith("." + s) for s in INTERNAL_SUFFIXES):
        return "internal", host
    if len(host) > 253 or not all(LABEL_RE.fullmatch(x) for x in labels):
        return "invalid", host
    return "domain", host


def parse_url(raw):
    """Return (kind, host, normalised URL)."""
    raw = raw.rstrip(".,;:!?)]}*_")
    try:
        parts = urlsplit(raw)
        host, port = parts.hostname, parts.port
    except ValueError:
        return "invalid", "", ""
    if not host:
        return "invalid", "", ""
    kind, host = classify_host(host)
    netloc = f"[{host}]" if ":" in host else host
    if port:
        netloc += f":{port}"
    safe = "/%:@!$&()*+,;=~-._"
    url = f"{parts.scheme.lower()}://{netloc}{quote(parts.path, safe=safe) or '/'}"
    if parts.query:
        url += "?" + quote(parts.query, safe=safe + "?")
    return ("invalid" if len(url) > MAX_URL else kind), host, url


def find_indicators(text):
    """Return ordered unique values per type, plus values set aside."""
    import tldextract

    suffixes = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
    found = {k: {} for k in ("url", "domain", "ip", "hash")}
    aside = {k: {} for k in ("internal", "invalid", "ambiguous")}
    text = refang(text)

    for raw in URL_RE.findall(text):
        kind, host, url = parse_url(raw)
        if kind in aside:
            aside[kind][host or raw[:200]] = True
        else:
            found["url"][url] = True
            found[kind][host] = True
    rest = URL_RE.sub(" ", text)

    for raw in DOMAIN_RE.findall(rest):
        kind, host = classify_host(raw)
        if kind == "internal":
            aside["internal"][host] = True
        elif kind == "domain" and suffixes(host).suffix:
            if host.rsplit(".", 1)[1] in FILE_LIKE:
                aside["ambiguous"][host] = True
            else:
                found["domain"][host] = True

    for raw in IPV4_RE.findall(rest) + IPV6_RE.findall(rest):
        raw = raw.rstrip(".")
        if len(raw) > 45:
            continue
        try:
            kind, value = classify_ip(raw)
        except ValueError:
            continue
        (aside["internal"] if kind == "internal" else found["ip"])[value] = True

    for raw in HASH_RE.findall(rest):
        found["hash"][raw.lower()] = True
    return found, aside


def select(file_hash, found):
    """File hash first, then one of each type in turn, so no type crowds out another."""
    chosen = [{"type": "hash", "value": file_hash, "source": "file"}]
    queues = {k: [v for v in found[k] if v != file_hash] for k in ("url", "domain", "ip", "hash")}
    ordered = []
    while any(queues.values()):
        for kind, queue in queues.items():
            if queue:
                ordered.append({"type": kind, "value": queue.pop(0), "source": "content"})
    room = MAX_INDICATORS - len(chosen)
    return chosen + ordered[:room], ordered[room:]


def defang(value):
    value = value.replace("`", "%60")
    return value.replace("http", "hxxp", 1).replace(".", "[.]") if "." in value else value


def build_comment(result):
    lines = [f"**Extraction: {result['status']}**", ""]
    lines += [f"- {n}" for n in result["notes"]]
    lines += ["", f"Indicators kept for lookup ({len(result['indicators'])}, shown defanged):", ""]
    for item in result["indicators"]:
        shown = defang(item["value"])
        shown = shown if len(shown) <= 200 else shown[:200] + "..."
        origin = " (this file)" if item["source"] == "file" else ""
        lines.append(f"- {item['type']}: `{shown}`{origin}")
    return "\n".join(lines)


def main(content_base64, file_type, file_hash):
    data = base64.b64decode(content_base64, validate=True)
    if hashlib.sha256(data).hexdigest() != file_hash:
        raise ValueError("Content does not match the intake hash")
    status, text, hashes, notes = "ok", "", [], []
    try:
        if file_type == "pdf":
            text, hashes, notes = read_pdf(data)
        elif file_type == "eml":
            text, hashes, notes = read_eml(data)
        elif file_type == "txt":
            text = data.decode("utf-8-sig")
        else:
            raise ValueError("Unsupported file type")
        if notes:
            status = "partial"
    except Exception as error:  # Any parser failure means a person must look.
        status = "failed"
        # Parser messages can quote file content, so only the class is reported.
        notes = [f"The file could not be read as {file_type} ({type(error).__name__})"]

    found, aside = find_indicators(text)
    for value in hashes:
        found["hash"][value] = True
    kept, over_cap = select(file_hash, found)
    if over_cap:
        notes.append(f"{len(over_cap)} indicator(s) dropped: over the limit of {MAX_INDICATORS}")
    for key, label in (("internal", "private or internal address(es) dropped"),
                       ("invalid", "invalid address(es) dropped"),
                       ("ambiguous", "name(s) that could be a file or a domain dropped")):
        if aside[key]:
            notes.append(f"{len(aside[key])} {label}")
    if len(text) > MAX_TEXT:
        notes.append(f"Text for the agent is cut to {MAX_TEXT} of {len(text)} characters")

    result = {
        "status": status,
        "needs_review": status != "ok",
        "complete": status == "ok" and not over_cap and not aside["invalid"]
        and not aside["ambiguous"] and len(text) <= MAX_TEXT,
        "indicators": kept,
        "dropped": {"over_cap": len(over_cap), **{k: len(v) for k, v in aside.items()}},
        "notes": notes,
        "text": text[:MAX_TEXT],
    }
    result["comment"] = build_comment(result)
    return result
