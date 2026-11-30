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

from urllib.parse import urlparse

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


def browser_login(start_url: str, actions: list[dict], headless: bool = True,
                  settle_ms: int = 800) -> dict:
    """
    Run a small action script in a real browser and return the auth state.

    actions is a list of single-key dicts, executed in order:
      {"goto": "https://site/login"}
      {"fill": ["#email", "{email}"]}        # selector, value
      {"click": "button[type=submit]"}
      {"wait_for": "#dashboard"}             # wait for a selector to appear
      {"wait_ms": 1500}

    Returns {"origin", "cookies": [...], "local_storage": {...}}.
    """
    _require()
    result = {"origin": "", "cookies": [], "local_storage": {}}
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=headless)
        ctx = browser.new_context()
        page = ctx.new_page()
        page.goto(start_url)
        for act in actions:
            (k, v), = act.items()
            if k == "goto":
                page.goto(v)
            elif k == "fill":
                page.fill(v[0], v[1])
            elif k == "click":
                page.click(v)
            elif k == "wait_for":
                page.wait_for_selector(v, timeout=15000)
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
