"""
Differential Response Engine — "noise-cancelling" response comparison.

Naive IDOR/BOLA checks compare two responses byte-for-byte and drown in false
positives: timestamps, CSRF tokens, request IDs and nonces differ on every
request even when the underlying DATA is identical. This utility normalises a
response (JSON or HTML/text) by neutralising those dynamic values, then compares
the stable remainder.

Used by checks/idor_semantic.py to prove "attacker A received the SAME data that
victim B sees for B's object" WITHOUT needing a hand-picked ownership marker.

HTML parsing uses the project's existing lxml dependency; JSON and text use
the standard library.
"""
from __future__ import annotations

import json
import re
from difflib import SequenceMatcher

from lxml import html as lxml_html

DYN = "<dyn>"

# Keys whose VALUES are volatile and must be neutralised before comparing.
DYNAMIC_KEY_PAT = re.compile(
    r"(?i)(^|[_\-])("
    r"ts|time|timestamp|datetime|date|created|updated|modified|expires?|"
    r"nonce|csrf|xsrf|token|secret|request[_\-]?id|req[_\-]?id|trace[_\-]?id|"
    r"correlation[_\-]?id|span[_\-]?id|session|sid|iat|exp|nbf|jti|etag|"
    r"last[_\-]?modified|version|signature|sig|hash|checksum|cache|rand|seed"
    r")($|[_\-])"
)

# Value patterns that are volatile regardless of their key.
VALUE_PATS = [
    re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"),          # JWT
    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),  # UUID
    re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:?\d{2})?"),  # ISO 8601
    re.compile(r"\b1[0-9]{9,12}\b"),                                                   # unix epoch (s/ms)
    re.compile(r"\b[0-9a-fA-F]{16,}\b"),                                               # long hex token/hash
]


def _neutralise_scalar(v):
    if not isinstance(v, str):
        return v
    out = v
    for pat in VALUE_PATS:
        out = pat.sub(DYN, out)
    return out


def normalize_json(obj, strip_keys=None):
    """Recursively replace dynamic values with a constant so structure stays comparable."""
    strip = {k.lower() for k in (strip_keys or [])}
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k.lower() in strip or DYNAMIC_KEY_PAT.search(str(k)):
                out[k] = DYN
            else:
                out[k] = normalize_json(v, strip_keys)
        return out
    if isinstance(obj, list):
        return [normalize_json(x, strip_keys) for x in obj]
    return _neutralise_scalar(obj)


def normalize_text(s: str) -> str:
    out = s
    for pat in VALUE_PATS:
        out = pat.sub(DYN, out)
    return re.sub(r"\s+", " ", out).strip()


def normalize_html(raw: str) -> str:
    """Keep visible text and a small stable DOM outline, dropping page weight."""
    try:
        root = lxml_html.fromstring(raw)
    except (ValueError, TypeError):
        return normalize_text(re.sub(r"(?s)<[^>]+>", " ", raw))

    for node in root.xpath("//script|//style|//noscript|//svg|//canvas|//template|//iframe"):
        node.drop_tree()

    parts = []
    for node in root.iter():
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        attrs = []
        for key in ("role", "name", "type", "aria-label"):
            value = node.get(key)
            if value:
                attrs.append(f'{key}="{value[:80]}"')
        parts.append("<" + tag + (" " + " ".join(attrs) if attrs else "") + ">")
        if node.text:
            parts.append(node.text)
        if node.tail:
            parts.append(node.tail)
    return normalize_text(" ".join(parts))


def canonical(raw: str, content_type: str = "", strip_keys=None) -> str:
    """Return a normalised, comparison-ready string for a raw response body."""
    looks_json = "json" in (content_type or "").lower() or raw.strip()[:1] in ("{", "[")
    if looks_json:
        try:
            return json.dumps(normalize_json(json.loads(raw), strip_keys), sort_keys=True)
        except Exception:
            pass
    if "html" in (content_type or "").lower() or re.search(
            r"(?is)<(?:html|body|form|div|main|p|h[1-6])\b", raw[:4096]):
        return normalize_html(raw)
    return normalize_text(raw)


def compare(a_raw: str, b_raw: str, content_type: str = "", strip_keys=None,
            equal_threshold: float = 0.98) -> dict:
    """
    Compare two response bodies after noise-cancelling.
    Returns {equal, similarity, a_len, b_len}. `similarity` is 0..1.
    """
    a = canonical(a_raw or "", content_type, strip_keys)
    b = canonical(b_raw or "", content_type, strip_keys)
    sim = SequenceMatcher(None, a, b).ratio() if (a or b) else 1.0
    return {
        "equal": sim >= equal_threshold,
        "similarity": round(sim, 4),
        "a_len": len(a),
        "b_len": len(b),
    }
