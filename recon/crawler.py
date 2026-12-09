"""
Attack-surface mapping — a polite, scope-bound crawler.

It discovers pages, links, forms, and parameters, then records them in State.
Crucially it crawls THROUGH a GuardedSession, so:
  - every fetch passes ScopeGuard first (it physically cannot wander off-target),
  - requests are throttled by the program's rate limit,
  - every request/response is captured as evidence.

Parsing uses lxml.html (already installed) — no BeautifulSoup / Playwright needed.
A JS-rendered target will need the Playwright backend later; this requests-based
crawler is the fast default and proves the pipeline today. Swap it out behind the
same crawl() signature without touching the orchestrator (tool-agnostic principle).
"""
from __future__ import annotations

import re
from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag, parse_qs

import lxml.html

from harness import GuardedSession, ScopeViolation

_AUTH_LOGIN_RX = re.compile(r"(?i)/(?:login|signin|sign-in|auth/login|session|token)(?:$|[/?])")
_AUTH_REG_RX = re.compile(r"(?i)/(?:register|signup|sign-up|users/register|accounts/new)(?:$|[/?])")
_AUTH_LOGOUT_RX = re.compile(r"(?i)/(?:logout|signout|sign-out)(?:$|[/?])")
_CSRF_NAME_RX = re.compile(r"(?i)(?:csrf|xsrf|authenticity|requestverification|_token)")
_JS_API_RX = re.compile(
    r"""(?:fetch|axios\.(?:get|post)|XMLHttpRequest|\.open\s*\(\s*['"][A-Z]+['"]\s*,)\s*\(?\s*['"](/[^'"\s<>]{1,160})['"]"""
)


def _classify_form(action: str, method: str, inputs: list[tuple[str, str]]) -> str:
    names = [n.lower() for n, _ in inputs]
    types = [t.lower() for _, t in inputs]
    has_pw = "password" in types or any("pass" in n for n in names)
    has_csrf = any(_CSRF_NAME_RX.search(n) and t == "hidden" for n, t in inputs)
    if _AUTH_LOGOUT_RX.search(action):
        return "form:auth_logout"
    if _AUTH_REG_RX.search(action) or (has_pw and any(k in names for k in ("confirm", "password2", "confirm_password"))):
        return "form:auth_register"
    if _AUTH_LOGIN_RX.search(action) or has_pw:
        return "form:auth_login"
    if method == "POST":
        return "form:post_csrf_protected" if has_csrf else "form:post_no_csrf"
    return "form"


def _classify_link(url: str) -> str:
    if _AUTH_LOGIN_RX.search(url):
        return "auth_login"
    if _AUTH_REG_RX.search(url):
        return "auth_register"
    if _AUTH_LOGOUT_RX.search(url):
        return "auth_logout"
    return "link"


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _clean(url: str) -> str:
    url, _frag = urldefrag(url)
    return url


def crawl(sess: GuardedSession, state, start_url: str,
          max_pages: int = 25, same_host_only: bool = True) -> dict:
    """
    BFS crawl from start_url. Returns a summary dict.
    Out-of-scope links are silently skipped (the guard refuses them anyway).
    """
    start_url = _clean(start_url)
    seen: set[str] = set()
    q: deque[tuple[str, str]] = deque([(start_url, "seed")])
    root_host = _host(start_url)
    pages_done = 0
    forms_found = 0
    skipped_scope = 0
    auth_workflows: list[dict] = []
    auth_required: list[dict] = []
    query_endpoints: list[dict] = []
    csrf_candidates: list[dict] = []

    while q and pages_done < max_pages:
        url, src = q.popleft()
        if url in seen:
            continue
        seen.add(url)

        try:
            r = sess.get(url)
        except ScopeViolation:
            skipped_scope += 1
            continue
        except Exception as e:                       # network hiccup — note and move on
            state.record_event(-1, "crawl_error", {"url": url, "error": str(e)})
            continue

        pages_done += 1
        if r.status_code in (401, 403):
            auth_required.append({
                "url": url,
                "status": r.status_code,
                "www_authenticate": r.headers.get("WWW-Authenticate", "")[:120],
            })
        ctype = r.headers.get("Content-Type", "")
        title = ""
        if "html" not in ctype.lower():
            state.add_page(url, title="(non-html)", status=r.status_code, discovered_from=src)
            continue

        try:
            doc = lxml.html.fromstring(r.content)
        except Exception:
            state.add_page(url, title="(parse-failed)", status=r.status_code, discovered_from=src)
            continue

        t = doc.findtext(".//title")
        title = (t or "").strip()[:200]
        state.add_page(url, title=title, status=r.status_code, discovered_from=src)

        # Record any query parameters already present on this URL.
        qs = parse_qs(urlparse(url).query)
        if qs:
            base_ep = url.split("?")[0]
            params = list(qs.keys())
            state.add_endpoint("GET", base_ep, params, kind="query", source=url)
            query_endpoints.append({"method": "GET", "url": base_ep, "params": params})

        # Links -> enqueue same-scope pages.
        for href in doc.xpath("//a/@href"):
            nxt = _clean(urljoin(url, href))
            if not nxt.startswith(("http://", "https://")):
                continue
            if same_host_only and _host(nxt) != root_host:
                continue
            link_kind = _classify_link(nxt)
            if link_kind in ("auth_login", "auth_register") and not _AUTH_LOGOUT_RX.search(nxt):
                auth_workflows.append({"kind": link_kind, "method": "GET", "url": nxt})
            if nxt not in seen:
                q.append((nxt, url))
            pq = parse_qs(urlparse(nxt).query)
            if pq:
                base_ep = nxt.split("?")[0]
                params = list(pq.keys())
                state.add_endpoint("GET", base_ep, params, kind="link", source=url)
                query_endpoints.append({"method": "GET", "url": base_ep, "params": params})

        # Lightweight static JS endpoint hints (same origin only, never executes JS).
        for script_text in doc.xpath("//script[not(@src)]/text()"):
            for match in _JS_API_RX.findall(script_text or "")[:20]:
                api_url = _clean(urljoin(url, match))
                if same_host_only and _host(api_url) != root_host:
                    continue
                state.add_endpoint("GET", api_url.split("?")[0], [], kind="api_hint", source=url)

        # Forms -> record method, action, and input names (the real input surface).
        for form in doc.xpath("//form"):
            action = _clean(urljoin(url, form.get("action") or url))
            method = (form.get("method") or "GET").upper()
            inputs = [
                (i.get("name"), i.get("type", i.tag))
                for i in form.xpath(".//input|.//textarea|.//select")
                if i.get("name")
            ]
            names = [n for n, _ in inputs]
            form_kind = _classify_form(action, method, inputs)
            state.add_endpoint(method, action, names, kind=form_kind, source=url)
            forms_found += 1
            if form_kind in ("form:auth_login", "form:auth_register"):
                auth_workflows.append({"kind": form_kind, "method": method, "url": action, "fields": names})
            elif form_kind.startswith("form:post"):
                csrf_candidates.append({
                    "method": method, "url": action, "fields": names,
                    "has_csrf_field": form_kind == "form:post_csrf_protected",
                })
            elif method == "GET" and names:
                query_endpoints.append({"method": "GET", "url": action, "params": names})

    summary = {
        "start_url": start_url,
        "pages_crawled": pages_done,
        "forms_found": forms_found,
        "skipped_out_of_scope": skipped_scope,
        "queue_remaining": len(q),
        "auth_workflows": auth_workflows[:10],
        "auth_required_pages": auth_required[:10],
        "query_endpoints": query_endpoints[:20],
        "csrf_candidates": csrf_candidates[:10],
    }
    state.record_event(-1, "crawl_summary", summary)
    return summary
