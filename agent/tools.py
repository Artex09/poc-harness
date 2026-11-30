"""
Tool Orchestrator — the catalog of actions the agent may take, and the glue
that runs them against the live context (guard, state, accounts, checks).

Each tool has: a name, a one-line description, an args schema (names only, for
the prompt), and a handler. The orchestrator shows the catalog to the LLM, the
LLM picks one, governance authorizes it, and call() runs it. Adding a new
capability = adding one Tool here; the orchestrator never changes (modular /
tool-agnostic principle).

Every tool returns a small JSON-able dict that becomes the next observation.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from recon.crawler import crawl
from checks import idor, access_control, reflected_xss, idor_semantic, blind_oast


@dataclass
class Tool:
    name: str
    description: str
    args: dict            # {arg_name: "what it is"} — documentation for the model
    handler: Callable     # (ctx, **args) -> dict


class Context:
    """Everything the tools need, in one bag."""
    def __init__(self, guard, state, evidence_dir, accounts, target_profile, config):
        self.guard = guard
        self.state = state
        self.evidence_dir = evidence_dir
        self.accounts = accounts
        self.target_profile = target_profile or {}
        self.config = config


# --------------------------------------------------------------------------- #
# Handlers
# --------------------------------------------------------------------------- #
def _h_crawl(ctx: Context, start_url: str = "", max_pages: int = 25) -> dict:
    start = start_url or ctx.config.start_url or ctx.target_profile.get("start_url", "")
    if not start:
        return {"ok": False, "error": "no start_url given or configured"}
    anon = ctx.accounts.get("anon") or ctx.accounts.anonymous("anon")
    return {"ok": True, **crawl(anon.session, ctx.state, start, max_pages=int(max_pages))}


def _h_list_surface(ctx: Context) -> dict:
    return {"ok": True, "surface": ctx.state.surface_summary()}


def _h_create_identity(ctx: Context, label: str, register_spec: dict | None = None,
                       login_spec: dict | None = None) -> dict:
    reg = register_spec or ctx.target_profile.get("register_spec")
    if not reg:
        return {"ok": False, "error": "no register_spec provided or in target profile"}
    log = login_spec or ctx.target_profile.get("login_spec")
    ident = ctx.accounts.create(label, reg, log)
    return {"ok": True, "label": label, "email": ident.email,
            "status": next((i["status"] for i in ctx.state.identities()
                            if i["label"] == label), "?")}


def _record_finding(ctx, name, url, confirmed, severity):
    ctx.state.add_finding(name, url, confirmed, severity=severity)


def _h_check_idor(ctx: Context, url_template: str, victim_object_id: str,
                  ownership_marker: str, attacker_label: str = "A",
                  victim_label: str = "B", use_anon: bool = True) -> dict:
    atk = ctx.accounts.get(attacker_label)
    vic = ctx.accounts.get(victim_label)
    if not atk or not vic:
        return {"ok": False, "error": f"need identities {attacker_label} and {victim_label} created first"}
    anon = (ctx.accounts.get("anon") or ctx.accounts.anonymous("anon")).session if use_anon else None
    target = {"url_template": url_template, "victim_object_id": str(victim_object_id),
              "ownership_marker": ownership_marker}
    confirmed = idor.run(ctx.guard, ctx.evidence_dir, target,
                         atk.session, vic.session, anon)
    url = url_template.format(id=victim_object_id)
    _record_finding(ctx, "idor", url, confirmed, "High" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "url": url}


def _h_check_idor_semantic(ctx: Context, url: str, attacker_label: str = "A",
                           victim_label: str = "B", use_anon: bool = True,
                           strip_keys: list | None = None) -> dict:
    atk = ctx.accounts.get(attacker_label)
    vic = ctx.accounts.get(victim_label)
    if not atk or not vic:
        return {"ok": False, "error": f"need identities {attacker_label} and {victim_label} created first"}
    anon = (ctx.accounts.get("anon") or ctx.accounts.anonymous("anon")).session if use_anon else None
    target = {"url": url, "strip_keys": strip_keys}
    confirmed = idor_semantic.run(ctx.guard, ctx.evidence_dir, target,
                                  atk.session, vic.session, anon)
    _record_finding(ctx, "idor_semantic", url, confirmed, "High" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "url": url}


def _h_check_blind_oast(ctx: Context, url_template: str, session_label: str = "anon",
                        method: str = "GET", wait: int = 15) -> dict:
    if not getattr(ctx, "orchestrator", None):
        return {"ok": False, "error": "OAST listener unavailable in this context"}
    listener = ctx.orchestrator.get_oast()
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    target = {"url_template": url_template, "method": method, "wait": wait}
    confirmed = blind_oast.run(ctx.guard, ctx.evidence_dir, target, ident.session, listener)
    url = url_template.replace("{oast}", listener.base_url + "/<canary>")
    _record_finding(ctx, "blind_oast", url, confirmed, "High" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "callback_url_base": listener.base_url}


def _h_browser_handoff(ctx: Context, label: str, start_url: str, actions: list,
                       auth_header_from: str | None = None) -> dict:
    """Log in with a real browser (JS/SPA), then bind the auth to a fast GuardedSession."""
    from recon import browser
    if not browser.PLAYWRIGHT_AVAILABLE:
        return {"ok": False, "error": "Playwright not installed. "
                "Run: pip install playwright && playwright install chromium"}
    state = browser.browser_login(start_url, actions)
    ident = ctx.accounts.get(label) or ctx.accounts.anonymous(label)
    summary = browser.apply_to_session(ident.session, state["origin"], state["cookies"],
                                       state.get("local_storage"), auth_header_from)
    ctx.state.add_identity(label, status="browser-auth", notes=str(summary))
    return {"ok": True, "label": label, **summary}


def _h_check_access_control(ctx: Context, url: str, sensitive_marker: str,
                            session_label: str = "anon") -> dict:
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    target = {"url": url, "sensitive_marker": sensitive_marker}
    confirmed = access_control.run(ctx.guard, ctx.evidence_dir, target, ident.session)
    _record_finding(ctx, "access_control", url, confirmed, "High" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "url": url}


def _h_check_reflected_xss(ctx: Context, url_template: str,
                           session_label: str = "anon") -> dict:
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    target = {"url_template": url_template}
    confirmed = reflected_xss.run(ctx.guard, ctx.evidence_dir, target, ident.session)
    _record_finding(ctx, "reflected_xss", url_template, confirmed, "Medium/High" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "url": url_template}


def _h_record_note(ctx: Context, key: str, value) -> dict:
    ctx.state.note(key, value)
    return {"ok": True, "noted": key}


def _h_finish(ctx: Context, summary: str = "") -> dict:
    return {"ok": True, "finished": True, "summary": summary}


# --------------------------------------------------------------------------- #
# Catalog
# --------------------------------------------------------------------------- #
def build_toolbox() -> dict[str, Tool]:
    tools = [
        Tool("recon_crawl", "Crawl the target from a start URL to map pages, forms, and parameters.",
             {"start_url": "optional; defaults to configured start", "max_pages": "int cap"}, _h_crawl),
        Tool("list_surface", "Show the attack surface discovered so far (pages, endpoints, identities, findings).",
             {}, _h_list_surface),
        Tool("create_identity", "Register a new test account you own and keep its session under `label`.",
             {"label": "e.g. A or B", "register_spec": "optional form spec override"}, _h_create_identity),
        Tool("check_idor", "Prove IDOR/BOLA: does attacker account read victim account's object? (both yours)",
             {"url_template": "URL with {id}", "victim_object_id": "id owned by victim",
              "ownership_marker": "string only victim's object contains",
              "attacker_label": "identity label", "victim_label": "identity label"}, _h_check_idor),
        Tool("check_idor_semantic", "Prove IDOR without a marker: attacker's response ~= victim's "
             "own response (dynamic fields neutralised). Also flags public-data exposure.",
             {"url": "victim's object URL", "attacker_label": "identity", "victim_label": "identity",
              "strip_keys": "optional json keys to ignore"}, _h_check_idor_semantic),
        Tool("check_blind_oast", "Prove BLIND injection (SSRF/XSS): plant a callback canary in a param "
             "and watch our listener for the target's out-of-band request.",
             {"url_template": "target URL with {oast} placeholder", "session_label": "identity",
              "method": "GET/POST", "wait": "seconds"}, _h_check_blind_oast),
        Tool("browser_handoff", "Use a real browser for JS/SPA login, then hand the auth cookies/JWT "
             "to a fast GuardedSession (needs Playwright).",
             {"label": "identity", "start_url": "login page", "actions": "list of browser steps"},
             _h_browser_handoff),
        Tool("check_access_control", "Does a low-priv/anon session receive sensitive data it shouldn't?",
             {"url": "endpoint", "sensitive_marker": "string proving a leak",
              "session_label": "identity to use"}, _h_check_access_control),
        Tool("check_reflected_xss", "Prove reflected XSS context safely (canary, no live payload spray).",
             {"url_template": "URL with {payload}", "session_label": "identity to use"}, _h_check_reflected_xss),
        Tool("record_note", "Save a note to persistent memory for later steps.",
             {"key": "string", "value": "any"}, _h_record_note),
        Tool("finish", "Stop: the goal is met or no further safe action remains.",
             {"summary": "what you concluded"}, _h_finish),
    ]
    return {t.name: t for t in tools}


def catalog_text(toolbox: dict[str, Tool]) -> str:
    lines = []
    for t in toolbox.values():
        args = ", ".join(f"{k}" for k in t.args) or "(none)"
        lines.append(f"- {t.name}({args}): {t.description}")
    return "\n".join(lines)
