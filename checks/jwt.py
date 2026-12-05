"""Bounded JWT inspection and low-impact GET-only verification probes."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

from harness import record_verdict


_WEAK_SECRET_CANDIDATES = (
    "secret", "password", "changeme", "123456", "development", "test",
    "jwt-secret", "your-256-bit-secret",
)
_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def _decode_part(value: str) -> dict:
    padded = value + "=" * (-len(value) % 4)
    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    result = json.loads(decoded.decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("JWT segment is not a JSON object")
    return result


def _encode_part(value: dict) -> str:
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _extract_token(sess, header_name: str, prefix: str, cookie_name: str) -> str:
    if cookie_name:
        try:
            token = sess.s.cookies.get(cookie_name) or ""
        except Exception:
            token = ""
        if token:
            return token.strip()
    headers = getattr(getattr(sess, "s", None), "headers", {}) or {}
    value = next((v for k, v in headers.items() if k.lower() == header_name.lower()), "")
    value = str(value).strip()
    if prefix and value.lower().startswith(prefix.lower()):
        value = value[len(prefix):].strip()
    return value


def _auth_kwargs(sess, token: str, header_name: str, prefix: str, cookie_name: str) -> dict:
    if cookie_name:
        cookies = {c.name: c.value for c in sess.s.cookies}
        cookies[cookie_name] = token
        return {"cookies": cookies, "headers": {header_name: None}}
    return {"headers": {header_name: f"{prefix}{token}"}}


def _unauth_kwargs(sess, header_name: str, cookie_name: str) -> dict:
    if not cookie_name:
        return {"headers": {header_name: None}}
    other_cookies = [f"{c.name}={c.value}" for c in sess.s.cookies if c.name != cookie_name]
    return {"headers": {"Cookie": "; ".join(other_cookies),
                        header_name: None, "Authorization": None}}


def _weak_secret_found(header: dict, signing_header: str,
                       payload_segment: str, signature_segment: str) -> bool:
    algorithm = str(header.get("alg", ""))
    digest = _HASHES.get(algorithm)
    if digest is None or not signature_segment:
        return False
    signing_input = f"{signing_header}.{payload_segment}".encode("ascii")
    try:
        signature = base64.urlsafe_b64decode(
            (signature_segment + "=" * (-len(signature_segment) % 4)).encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return False
    for candidate in _WEAK_SECRET_CANDIDATES:
        expected = hmac.new(candidate.encode("utf-8"), signing_input, digest).digest()
        if hmac.compare_digest(signature, expected):
            return True
    return False


def _make_token(header: dict, payload_segment: str) -> str:
    return f"{_encode_part(header)}.{payload_segment}."


def run(guard, evidence_dir, target, sess):
    token = _extract_token(sess, target.get("header_name", "Authorization"),
                           target.get("header_prefix", "Bearer "),
                           target.get("cookie_name", ""))
    if not token or len(token) > 16384:
        raise ValueError("no JWT found in the selected session or token exceeds the 16 KiB limit")
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("selected session value is not a compact JWT")
    header, payload = _decode_part(parts[0]), _decode_part(parts[1])
    algorithm = str(header.get("alg", ""))
    weak_secret = _weak_secret_found(header, parts[0], parts[1], parts[2])

    probe_url = str(target.get("probe_url") or "")
    test_none = bool(target.get("test_none", True))
    test_tampering = bool(target.get("test_claim_tampering", True))
    findings = ["jwt_weak_secret"] if weak_secret else []
    statuses = {}
    if algorithm.lower() == "none" and not parts[2]:
        findings.append("jwt_unsigned_token")

    if probe_url and (test_none or test_tampering):
        method = str(target.get("method", "GET")).upper()
        if method != "GET":
            raise ValueError("JWT verification probes are limited to GET")
        success_marker = str(target.get("success_marker") or "")
        if not success_marker:
            raise ValueError("active JWT probes need a success_marker unique to the protected response")
        header_name = target.get("header_name", "Authorization")
        prefix = target.get("header_prefix", "Bearer ")
        cookie_name = target.get("cookie_name", "")
        baseline = sess.get(probe_url, **_auth_kwargs(sess, token, header_name, prefix, cookie_name))
        statuses["baseline"] = baseline.status_code
        unauthenticated = sess.get(probe_url, **_unauth_kwargs(sess, header_name, cookie_name))
        statuses["unauthenticated"] = unauthenticated.status_code
        baseline_accepted = (200 <= baseline.status_code < 300
                             and success_marker in baseline.text
                             and success_marker not in unauthenticated.text)

        if baseline_accepted and test_none and algorithm.lower() != "none":
            unsigned_header = dict(header)
            unsigned_header["alg"] = "none"
            forged = _make_token(unsigned_header, parts[1])
            response = sess.get(probe_url, **_auth_kwargs(sess, forged, header_name, prefix, cookie_name))
            statuses["none"] = response.status_code
            if 200 <= response.status_code < 300 and success_marker in response.text:
                findings.append("jwt_alg_none_accepted")

        if baseline_accepted and test_tampering and algorithm.lower() != "none":
            altered_payload = dict(payload)
            altered_payload["poc_harness_signature_probe"] = "invalid-signature"
            forged = f"{parts[0]}.{_encode_part(altered_payload)}.{parts[2]}"
            response = sess.get(probe_url, **_auth_kwargs(sess, forged, header_name, prefix, cookie_name))
            statuses["tampered_claim"] = response.status_code
            if 200 <= response.status_code < 300 and success_marker in response.text:
                findings.append("jwt_invalid_signature_accepted")

    confirmed = bool(findings)
    reason = ("JWT weakness confirmed: " + ", ".join(findings) if confirmed else
              "No configured weak-secret or invalid-token acceptance signal was observed.")
    record_verdict(evidence_dir, {
        "check": "jwt", "url": probe_url or "session token (offline inspection)",
        "confirmed": confirmed, "algorithm": algorithm,
        "claim_names": sorted(str(k) for k in payload)[:40],
        "weak_secret_candidate_found": weak_secret,
        "probe_statuses": statuses, "signals": findings, "reason": reason,
    })
    return confirmed


def _tool_handler(ctx, session_label: str = "anon", probe_url: str = "",
                  header_name: str = "Authorization", header_prefix: str = "Bearer ",
                  cookie_name: str = "", method: str = "GET", test_none: bool = True,
                  test_claim_tampering: bool = True, success_marker: str = "") -> dict:
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    target = {"probe_url": probe_url, "header_name": header_name,
              "header_prefix": header_prefix, "cookie_name": cookie_name,
              "method": method, "test_none": test_none,
              "test_claim_tampering": test_claim_tampering,
              "success_marker": success_marker}
    confirmed = run(ctx.guard, ctx.evidence_dir, target, ident.session)
    ctx.state.add_finding("jwt", probe_url or "session token", confirmed,
                          severity="High" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "url": probe_url or None}


TOOL_PLUGIN = {
    "name": "check_jwt",
    "description": "Inspect a JWT from a session and optionally test bounded weak-secret, unsigned-token, and claim-signature checks against a protected GET endpoint.",
    "args": {
        "session_label": "identity whose session holds the JWT",
        "probe_url": "optional in-scope GET endpoint that accepts the JWT",
        "header_name": "auth header; defaults to Authorization",
        "header_prefix": "auth prefix; defaults to Bearer followed by a space",
        "cookie_name": "optional cookie name containing the JWT",
        "method": "GET only for active probes",
        "test_none": "try an unsigned alg=none token after a valid-token baseline",
        "test_claim_tampering": "change a harmless claim while retaining the original signature",
        "success_marker": "required marker unique to the protected response for active probes",
    },
    "handler": _tool_handler,
}
