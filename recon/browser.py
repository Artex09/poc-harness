"""
Hybrid Browser -> API handoff.

Heavy headless browsers are slow; raw HTTP is fast but can't run the JavaScript
that many SPAs require just to log in. So use each for what it's good at:

  Playwright  ->  only for the hard part: sign-up / JS challenges / login,
                  which produce an authenticated cookie jar (and sometimes a
                  JWT in localStorage).
  GuardedSession -> everything after: fast, scope-checked, evidence-logged
                  requests carrying those credentials.

browser_login() runs a short action script and returns the resulting cookies +
localStorage. apply_to_session() injects them into a GuardedSession so the rest
of the run is fast HTTP that still passes the Scope Guard.

Playwright is an OPTIONAL dependency. This module imports fine without it; only
browser_login() needs it. Install once:
    pip install playwright && playwright install chromium
"""
from __future__ import annotations

import json
from urllib.parse import urljoin, urlparse

from harness import ScopeViolation


def _json_js(obj) -> str:
    """Serialize a dict for safe inline embedding in injected JavaScript."""
    return json.dumps(obj)


def scope_allows_request(guard, url: str, method: str = "GET") -> tuple[bool, str]:
    """Decide whether a browser-issued request (document, subresource, XHR/fetch,
    or a redirect target) is in scope. Returns (allowed, reason).

    Host/host:port/path scope is enforced; the destructive-verb block is *not*
    applied here (enforce_method=False) because these are the application's own
    requests — aborting its POST/PUT mid-login would break the page, and our own
    attack requests are gated separately through GuardedSession. Factored out as a
    pure function so it is unit-testable without launching a real browser."""
    if guard is None:
        return True, ""
    try:
        guard.check(url, method, enforce_method=False)
        return True, ""
    except ScopeViolation as e:
        return False, str(e)

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except Exception:
    PLAYWRIGHT_AVAILABLE = False


def _require():
    if not PLAYWRIGHT_AVAILABLE:
        raise RuntimeError(
            "Playwright is not installed. The requests-based crawler works without it; "
            "the browser handoff needs it:\n"
            "    pip install playwright && playwright install chromium")


# Built-in anti-automation evasions (no extra dependency). Injected before any page
# script runs, so navigator.webdriver et al. look like a real browser. For heavier
# fingerprinting, `pip install playwright-stealth` is used automatically if present.
STEALTH_JS = """
Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
Object.defineProperty(navigator, 'languages', {get: () => ['en-US', 'en']});
Object.defineProperty(navigator, 'plugins', {get: () => [1, 2, 3, 4, 5]});
window.chrome = window.chrome || {runtime: {}};
const _q = window.navigator.permissions && window.navigator.permissions.query;
if (_q) {
  window.navigator.permissions.query = (p) => (
    p && p.name === 'notifications'
      ? Promise.resolve({state: Notification.permission})
      : _q(p)
  );
}
const _gp = WebGLRenderingContext.prototype.getParameter;
WebGLRenderingContext.prototype.getParameter = function (p) {
  if (p === 37445) return 'Intel Inc.';
  if (p === 37446) return 'Intel Iris OpenGL Engine';
  return _gp.call(this, p);
};
"""


def stealth_script() -> str:
    """The init script that masks common automation indicators."""
    return STEALTH_JS


def _apply_stealth(ctx):
    ctx.add_init_script(STEALTH_JS)
    try:                                   # use playwright-stealth too, if installed
        from playwright_stealth import stealth_sync  # type: ignore
        return stealth_sync
    except Exception:
        return None


def browser_login(start_url: str, actions: list[dict], headless: bool = True,
                  settle_ms: int = 800, stealth: bool = True,
                  wait_networkidle: bool = True,
                  inject_cookies: list[dict] | None = None,
                  inject_local_storage: dict | None = None,
                  guard=None) -> dict:
    """If `guard` (a ScopeGuard) is passed, every navigation URL is scope-checked
    before the browser visits it — so the browser can't be steered off-target."""
    """
    Run a small action script in a real browser and return the auth state.

    actions is a list of single-key dicts, executed in order:
      {"goto": "https://site/login"}
      {"fill": ["#email", "{email}"]}        # selector, value
      {"click": "button[type=submit]"}
      {"wait_for": "#dashboard"}             # wait for a selector to appear
      {"wait_networkidle": true}             # wait for network activity to settle (SPAs)
      {"wait_ms": 1500}

    stealth masks automation indicators; wait_networkidle waits for XHR/fetch to
    settle after navigation (SPA-friendly). inject_cookies/inject_local_storage
    pre-authenticate the context so the browser starts as a real logged-in user.

    Returns {"origin", "cookies": [...], "local_storage": {...}}.
    """
    _require()
    goto_wait = "networkidle" if wait_networkidle else "load"
    def _nav(page, url):
        if guard is not None:
            guard.resolve_url(url, "GET")    # host/path/DNS preflight before navigation
        page.goto(url, wait_until=goto_wait)
        if guard is not None:
            try:
                guard.resolve_url(page.url, "GET")  # validate the final URL after redirects
            except ScopeViolation:
                page.goto("about:blank", wait_until="load")
                raise
    result = {"origin": "", "cookies": [], "local_storage": {}}
    blocked: list[str] = []
    with sync_playwright() as p:
        # Target requests must not inherit a system/browser proxy. Downloads are
        # disabled so an untrusted page cannot persist large files to user paths.
        browser = p.chromium.launch(headless=headless, args=["--no-proxy-server"])
        ctx = browser.new_context(accept_downloads=False)
        if stealth:
            _apply_stealth(ctx)
        if guard is not None:
            # Scope-gate EVERY request the browser makes — documents, subresources,
            # XHR/fetch — AND every redirect hop. Playwright follows the redirects of
            # a continue_()'d request internally WITHOUT re-firing the route handler,
            # so a continued in-scope request that 3xx-redirects off-host would reach
            # that host ungated. To close that hole we fetch each in-scope request
            # ourselves with redirects disabled, gate the Location, and only then
            # fulfill — so an out-of-scope redirect target is aborted before the
            # browser ever connects to it. Fulfilling preserves Set-Cookie, so the
            # login handoff still captures the session.
            def _route(route):
                req = route.request
                url = req.url
                if urlparse(url).scheme not in ("http", "https"):
                    route.continue_(); return            # data:/blob:/about: — not network
                if not scope_allows_request(guard, url, req.method)[0]:
                    blocked.append(f"{req.method} {url}")
                    route.abort(); return
                try:
                    guard.resolve_url(url, req.method, enforce_method=False)
                except ScopeViolation:
                    blocked.append(f"DNS {req.method} {url}")
                    route.abort(); return
                try:
                    guard.gate()                          # shared per-target rate limit + request budget
                except ScopeViolation:
                    blocked.append(f"BUDGET {req.method} {url}")
                    route.abort(); return
                try:
                    resp = route.fetch(max_redirects=0)   # one hop; never auto-follow off-host
                except Exception:
                    # Fail CLOSED: do NOT fall back to continue_() — that would restore
                    # Playwright's ungated internal redirect-following on this error path.
                    blocked.append(f"ERROR {req.method} {url}")
                    route.abort(); return
                if 300 <= resp.status < 400:
                    target = urljoin(url, resp.headers.get("location", ""))
                    if target:
                        try:
                            guard.resolve_url(target, "GET", enforce_method=False)
                        except ScopeViolation:
                            blocked.append(f"REDIRECT {target}")
                            route.abort(); return
                route.fulfill(response=resp)
            ctx.route("**/*", _route)
        if inject_cookies:
            ctx.add_cookies(inject_cookies)
        page = ctx.new_page()
        if inject_local_storage:
            origin = start_url
            page.add_init_script(
                "(() => { const d=%s; for (const k in d) localStorage.setItem(k, d[k]); })()"
                % _json_js(inject_local_storage))
        _nav(page, start_url)
        for act in actions:
            (k, v), = act.items()
            if k == "goto":
                _nav(page, v)
            elif k == "fill":
                page.fill(v[0], v[1])
            elif k == "click":
                page.click(v)
            elif k == "wait_for":
                page.wait_for_selector(v, timeout=15000)
            elif k == "wait_networkidle":
                page.wait_for_load_state("networkidle")
            elif k == "wait_ms":
                page.wait_for_timeout(int(v))
        page.wait_for_timeout(settle_ms)
        result["origin"] = urlparse(page.url).scheme + "://" + urlparse(page.url).netloc
        result["cookies"] = ctx.cookies()
        try:
            result["local_storage"] = page.evaluate(
                "() => Object.fromEntries(Object.entries(window.localStorage))")
        except Exception:
            result["local_storage"] = {}
        browser.close()
    result["blocked_requests"] = len(blocked)
    result["blocked_sample"] = blocked[:10]
    return result


def _looks_like_jwt(v: str) -> bool:
    return isinstance(v, str) and v.count(".") == 2 and v.startswith("eyJ")


def apply_to_session(guarded, origin: str, cookies: list[dict],
                     local_storage: dict | None = None, auth_header_from: str | None = None):
    """
    Inject browser auth state into a GuardedSession.

    - cookies -> the session's cookie jar (domain/path preserved)
    - a JWT found in localStorage -> Authorization: Bearer <jwt>
      (auto-detected, or name the key via auth_header_from)
    Returns a short summary of what was transferred.
    """
    jar = guarded.s.cookies
    n = 0
    for c in cookies or []:
        jar.set(c.get("name"), c.get("value"),
                domain=c.get("domain", "").lstrip("."), path=c.get("path", "/"))
        n += 1

    token = None
    ls = local_storage or {}
    if auth_header_from and auth_header_from in ls:
        token = ls[auth_header_from]
    else:
        token = next((v for v in ls.values() if _looks_like_jwt(v)), None)
    if token:
        guarded.s.headers["Authorization"] = f"Bearer {token}"

    return {"cookies_transferred": n, "bearer_token_set": bool(token), "origin": origin}
