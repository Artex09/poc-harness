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

from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag, parse_qs

import lxml.html

from harness import GuardedSession, ScopeViolation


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
            state.add_endpoint("GET", url.split("?")[0], list(qs.keys()), kind="query", source=url)

        # Links -> enqueue same-scope pages.
        for href in doc.xpath("//a/@href"):
            nxt = _clean(urljoin(url, href))
            if not nxt.startswith(("http://", "https://")):
                continue
            if same_host_only and _host(nxt) != root_host:
                continue
            if nxt not in seen:
                q.append((nxt, url))
            pq = parse_qs(urlparse(nxt).query)
            if pq:
                state.add_endpoint("GET", nxt.split("?")[0], list(pq.keys()), kind="link", source=url)

        # Forms -> record method, action, and input names (the real input surface).
        for form in doc.xpath("//form"):
            action = _clean(urljoin(url, form.get("action") or url))
            method = (form.get("method") or "GET").upper()
            names = [i.get("name") for i in form.xpath(".//input|.//textarea|.//select")
                     if i.get("name")]
            state.add_endpoint(method, action, names, kind="form", source=url)
            forms_found += 1

    summary = {
        "start_url": start_url,
        "pages_crawled": pages_done,
        "forms_found": forms_found,
        "skipped_out_of_scope": skipped_scope,
        "queue_remaining": len(q),
    }
    state.record_event(-1, "crawl_summary", summary)
    return summary
