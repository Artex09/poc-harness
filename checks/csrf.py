"""CSRF inspection with an optional, explicitly approved negative-token probe.

The active probe sends one caller-supplied test request to an in-scope GET or
POST endpoint. Use only a test account and harmless test data. The check never
invents or retries a state-changing request.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from lxml import html as lxml_html

from harness import record_verdict


_TOKEN_NAME = re.compile(r"(?i)(csrf|xsrf|authenticity|requestverification)")
_REJECT_BODY = re.compile(
    r"(?i)(csrf|xsrf|token).{0,50}(missing|invalid|required)|"
    r"(invalid|missing|required).{0,30}(csrf|xsrf|token)|forbidden|unauthorized"
)


def _form_token_name(page: str, page_url: str, action_url: str, method: str) -> str:
    try:
        root = lxml_html.fromstring(page)
    except Exception:
        return ""
    for form in root.xpath("//form"):
        form_method = (form.get("method") or "GET").upper()
        resolved_action = urlsplit(urljoin(page_url, form.get("action") or page_url))
        target_action = urlsplit(action_url)
        if (form_method != method or resolved_action.netloc.lower() != target_action.netloc.lower()
                or resolved_action.path != target_action.path):
            continue
        for field in form.xpath(".//input[@name]"):
            name = field.get("name", "")
            if field.get("type", "").lower() == "hidden" and _TOKEN_NAME.search(name):
                return name
    return ""


def run(guard, evidence_dir, target, sess):
    url = target["url"]
    method = str(target.get("method", "POST")).upper()
    if method not in {"GET", "POST"}:
        raise ValueError("CSRF probes are limited to GET and POST")
    request_data = target.get("request_data")
    if not isinstance(request_data, dict):
        raise ValueError("request_data must be a caller-supplied dict of harmless test values")

    token_param = str(target.get("token_param") or "")
    token_header = str(target.get("token_header") or "")
    page_url = str(target.get("page_url") or "")
    if page_url and not token_param:
        page = sess.get(page_url)
        token_param = _form_token_name(page.text, page_url, url, method)

    mode = str(target.get("probe_mode", "missing")).lower()
    if mode not in {"missing", "mismatched"}:
        raise ValueError("probe_mode must be 'missing' or 'mismatched'")
    if mode == "mismatched" and not (token_param or token_header):
        raise ValueError("mismatched-token mode needs token_param or token_header")

    fields = dict(request_data)
    headers = dict(target.get("headers") or {})
    if token_param:
        matching_key = next((k for k in fields if k.lower() == token_param.lower()), token_param)
        if mode == "missing":
            fields.pop(matching_key, None)
        else:
            fields[matching_key] = "poc-harness-invalid-csrf-token"
    if token_header:
        header_key = next((k for k in headers if k.lower() == token_header.lower()), token_header)
        headers[header_key] = ("poc-harness-invalid-csrf-token" if mode == "mismatched" else None)

    kwargs = {"headers": headers} if headers else {}
    if method == "GET":
        response = sess.get(url, params=fields, **kwargs)
    elif target.get("request_format", "form") == "json":
        response = sess.post(url, json=fields, **kwargs)
    else:
        response = sess.post(url, data=fields, **kwargs)

    body = response.text[:5000]
    success_marker = str(target.get("success_marker") or "")
    response_accepted = 200 <= response.status_code < 300 and not _REJECT_BODY.search(body)
    accepted = response_accepted and bool(success_marker) and success_marker in body

    confirmed = bool(accepted)
    reason = ("The endpoint accepted the supplied test request without a valid CSRF token."
              if confirmed else
              "The response looked successful but no unique success_marker was configured."
              if response_accepted and not success_marker else
              "The endpoint rejected the request or the success marker was not observed.")
    record_verdict(evidence_dir, {
        "check": "csrf", "url": url, "method": method, "confirmed": confirmed,
        "probe_mode": mode, "token_parameter": token_param or None,
        "token_header": token_header or None, "status": response.status_code,
        "response_accepted": bool(response_accepted),
        "success_marker_observed": bool(success_marker and success_marker in body),
        "reason": reason,
    })
    return confirmed


def _tool_handler(ctx, url: str, request_data: dict, method: str = "POST",
                  page_url: str = "", token_param: str = "", token_header: str = "",
                  probe_mode: str = "missing", request_format: str = "form",
                  headers: dict | None = None, success_marker: str = "",
                  session_label: str = "anon") -> dict:
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    target = {"url": url, "request_data": request_data, "method": method,
              "page_url": page_url, "token_param": token_param,
              "token_header": token_header, "probe_mode": probe_mode,
              "request_format": request_format, "headers": headers,
              "success_marker": success_marker}
    confirmed = run(ctx.guard, ctx.evidence_dir, target, ident.session)
    ctx.state.add_finding("csrf", url, confirmed, severity="Medium" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "url": url, "method": method}


TOOL_PLUGIN = {
    "name": "check_csrf",
    "description": "Inspect a state-changing form and send one approved test request without or with a mismatched CSRF token.",
    "args": {
        "url": "in-scope state-changing action URL",
        "request_data": "harmless values for a test account; this request may change test state",
        "method": "GET or POST; defaults to POST",
        "page_url": "optional page URL used to discover a hidden token field",
        "token_param": "optional token field name; inferred from the form when possible",
        "token_header": "optional CSRF header name to omit or mismatch",
        "probe_mode": "missing or mismatched; defaults to missing",
        "request_format": "form or json",
        "headers": "optional request headers",
        "success_marker": "response text unique to a successful state change; required for confirmation",
        "session_label": "identity label; defaults to anon",
    },
    "handler": _tool_handler,
}
