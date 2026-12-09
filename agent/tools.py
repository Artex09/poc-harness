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

import importlib
import hashlib
import inspect
import json
import os
import pkgutil
import re
from dataclasses import dataclass, field
from typing import Callable

import checks
from recon.crawler import crawl
from checks import (idor, access_control, reflected_xss, idor_semantic, blind_oast,
                    business_logic, race_condition, deserialization)
from agent import healing
from agent.governance import (RISK_AUTH, RISK_DESTRUCTIVE, RISK_READ_ONLY,
                              RISK_STATE_CHANGING, classify_action_risk)
from agent.planner import PlanGraph
from agent.chain import run_chain, Blackboard
from harness import ScopeViolation, summarize_response, scrub_secrets, _redact


@dataclass
class Tool:
    name: str
    description: str
    args: dict            # {arg_name: "what it is"} — documentation for the model
    handler: Callable     # (ctx, **args) -> dict
    required_args: set[str] = field(default_factory=set)
    risk_level: str = RISK_READ_ONLY
    prerequisites: tuple[str, ...] = ()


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
                       login_spec: dict | None = None, verify_spec: dict | None = None) -> dict:
    reg = register_spec or ctx.target_profile.get("register_spec")
    if not reg:
        return {"ok": False, "error": "no register_spec provided or in target profile"}
    log = login_spec or ctx.target_profile.get("login_spec")
    ver = verify_spec or ctx.target_profile.get("verify_spec")
    clean_spec = ctx.target_profile.get("cleanup_spec")
    ident = ctx.accounts.create(label, reg, log, verify_spec=ver, cleanup_spec=clean_spec)
    out = {
        "ok": not ident.manual_action_required and ident.status not in ("register-failed", "login-failed", "login-no-session"),
        "label": label,
        "email": ident.email,
        "status": ident.status,
        "verified": ident.verified,
    }
    if ident.manual_action_required:
        out["manual_action_required"] = True
        out["error"] = ident.manual_reason
    return out


def _h_login_identity(ctx: Context, label: str, login_spec: dict | None = None,
                      email: str = "", password: str = "") -> dict:
    spec = login_spec or ctx.target_profile.get("login_spec")
    if not spec:
        return {"ok": False, "error": "no login_spec provided or in target profile"}
    ident = ctx.accounts.login(label, spec, email=email, password=password)
    out = {
        "ok": ident.verified,
        "label": label,
        "status": ident.status,
        "verified": ident.verified,
    }
    if ident.manual_action_required:
        out["manual_action_required"] = True
        out["error"] = ident.manual_reason
    elif not ident.verified:
        out["error"] = f"authentication did not yield an active session ({ident.status})"
    return out


def _h_verify_session(ctx: Context, label: str, verify_url: str = "",
                      expected_marker: str = "", unauth_marker: str = "") -> dict:
    return ctx.accounts.verify_session(
        label, verify_url=verify_url,
        expected_marker=expected_marker, unauth_marker=unauth_marker,
    )


def _record_finding(ctx, name, url, confirmed, severity):
    ctx.state.add_finding(name, url, confirmed, severity=severity)


def _outcome_result(ctx, name, url, outcome, severity_if_confirmed, **extra) -> dict:
    """Normalize a three-state CheckOutcome (or legacy bool) into a tool result.

    Only a CONFIRMED outcome records a finding and carries a severity; DISPROVEN
    and UNKNOWN flow through as terminal states so the report can tell an actively
    disproven result apart from one with insufficient evidence.
    """
    confirmed = bool(outcome)
    state = str(getattr(outcome, "state", "CONFIRMED" if confirmed else "UNKNOWN"))
    _record_finding(ctx, name, url, confirmed, severity_if_confirmed if confirmed else "")
    return {"ok": True, "confirmed": confirmed,
            "disproven": state == "DISPROVEN", "terminal_state": state,
            "url": url, **extra}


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
    outcome = idor.run(ctx.guard, ctx.evidence_dir, target,
                       atk.session, vic.session, anon)
    url = url_template.format(id=victim_object_id)
    return _outcome_result(ctx, "idor", url, outcome, "High")


def _h_check_idor_semantic(ctx: Context, url: str, attacker_label: str = "A",
                           victim_label: str = "B", use_anon: bool = True,
                           strip_keys: list | None = None) -> dict:
    atk = ctx.accounts.get(attacker_label)
    vic = ctx.accounts.get(victim_label)
    if not atk or not vic:
        return {"ok": False, "error": f"need identities {attacker_label} and {victim_label} created first"}
    anon = (ctx.accounts.get("anon") or ctx.accounts.anonymous("anon")).session if use_anon else None
    target = {"url": url, "strip_keys": strip_keys}
    outcome = idor_semantic.run(ctx.guard, ctx.evidence_dir, target,
                                atk.session, vic.session, anon)
    return _outcome_result(ctx, "idor_semantic", url, outcome, "High")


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
    stub = bool(getattr(getattr(ctx.config, "browser", None), "stub_blocked_assets", False))
    try:
        state = browser.browser_login(
            start_url, actions, guard=ctx.guard,
            evidence_dir=ctx.evidence_dir, stub_blocked_assets=stub,
        )
    except ScopeViolation as e:
        return {"ok": False, "error": f"scope: {e}"}
    ident = ctx.accounts.get(label) or ctx.accounts.anonymous(label)
    summary = browser.apply_to_session(ident.session, state["origin"], state["cookies"],
                                       state.get("local_storage"), auth_header_from)
    ident.verified = bool(summary.get("cookies_transferred") or summary.get("bearer_token_set"))
    ident.status = "browser-auth" if ident.verified else "browser-no-session"
    ctx.state.add_identity(label, status=ident.status, notes=str(summary))
    out = {"ok": True, "label": label, "verified": ident.verified, **summary}
    if state.get("blocked_requests"):
        out["blocked_requests"] = state["blocked_requests"]
        out["blocked_hosts"] = state.get("blocked_hosts", [])
        out["scope_hint"] = (
            "Out-of-scope browser resources were blocked; add required read-only CDNs/SSO "
            "hosts to browser_allowed_assets in scope.yaml if login rendering depends on them."
        )
    return out


def _h_check_access_control(ctx: Context, url: str, sensitive_marker: str,
                            session_label: str = "anon") -> dict:
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    target = {"url": url, "sensitive_marker": sensitive_marker}
    outcome = access_control.run(ctx.guard, ctx.evidence_dir, target, ident.session)
    return _outcome_result(ctx, "access_control", url, outcome, "High")


def _h_check_reflected_xss(ctx: Context, url_template: str,
                           session_label: str = "anon") -> dict:
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    target = {"url_template": url_template}
    confirmed = reflected_xss.run(ctx.guard, ctx.evidence_dir, target, ident.session)
    _record_finding(ctx, "reflected_xss", url_template, confirmed, "Medium/High" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "url": url_template}


def _h_http_request(ctx: Context, url: str, method: str = "GET", headers: dict | None = None,
                    params: dict | None = None, json_body=None, data=None,
                    session_label: str = "anon", heal: bool = False) -> dict:
    """Low-level scope-checked request. The building block for attack chains.
    heal=True turns on the self-correction loop (reformulate on WAF/4xx/5xx)."""
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    kwargs = {}
    if headers: kwargs["headers"] = headers
    if params: kwargs["params"] = params
    if json_body is not None: kwargs["json"] = json_body
    if data is not None: kwargs["data"] = data
    if heal:
        llm = getattr(ctx, "llm", None)
        resp, attempts = healing.request_with_healing(ident.session, llm, method, url, **kwargs)
    else:
        resp = ident.session.request(method, url, **kwargs)
        attempts = [{"status": resp.status_code}]
    try:
        js = resp.json()
        if len(json.dumps(js, default=str)) > 3000:
            js = ({"_truncated": True, "_keys": list(js)[:40]}
                  if isinstance(js, dict) else None)
    except Exception:
        js = None
    body = summarize_response(resp.text, resp.headers.get("Content-Type", ""))
    response_headers = _redact(dict(resp.headers))
    response_headers = {k: (v if v == "<redacted>" else scrub_secrets(str(v)))
                        for k, v in response_headers.items()}
    return {"ok": True, "status": resp.status_code, "url": url, "json": js,
            "body": body["summary"], "body_truncated": body["truncated"],
            "body_length": body["original_length"],
            "headers": response_headers, "attempts": attempts}


def _h_run_attack_chain(ctx: Context, nodes: list) -> dict:
    """Execute a multi-step dependency graph: output of one step feeds the next."""
    toolbox = ctx.orchestrator.toolbox
    graph = PlanGraph.from_dicts(nodes)
    summary = run_chain(graph, toolbox, ctx, Blackboard())
    return {"ok": True, **summary}


def _h_check_business_logic(ctx: Context, url_template: str, good_value=1, bad_value=-5,
                            numeric_field: str = "total", label: str = "workflow-abuse",
                            session_label: str = "anon") -> dict:
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    target = {"good_url": url_template.replace("{value}", str(good_value)),
              "bad_url": url_template.replace("{value}", str(bad_value)),
              "numeric_field": numeric_field, "label": label}
    confirmed = business_logic.run(ctx.guard, ctx.evidence_dir, target, ident.session)
    _record_finding(ctx, "business_logic", target["bad_url"], confirmed, "High" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "url": target["bad_url"]}


def _h_check_race_condition(ctx: Context, url: str, method: str = "POST", concurrency: int = 30,
                            success_marker: str = "", expected_max: int = 1,
                            session_label: str = "anon") -> dict:
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    cookies = {c.name: c.value for c in ident.session.s.cookies}
    headers = {}
    if ident.session.s.headers.get("Authorization"):
        headers["Authorization"] = ident.session.s.headers["Authorization"]
    target = {"url": url, "method": method, "success_marker": success_marker,
              "expected_max": expected_max}
    confirmed = race_condition.run(ctx.guard, ctx.evidence_dir, target,
                                   concurrency=concurrency, cookies=cookies, headers=headers)
    _record_finding(ctx, "race_condition", url, confirmed, "High" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "url": url}


def _h_check_deserialization(ctx: Context, url: str, method: str = "POST", wait: int = 8,
                             carry: str = "body", session_label: str = "anon") -> dict:
    if not getattr(ctx, "orchestrator", None):
        return {"ok": False, "error": "OAST listener unavailable in this context"}
    listener = ctx.orchestrator.get_oast()
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    target = {"url": url, "method": method, "as": carry}
    confirmed = deserialization.run(ctx.guard, ctx.evidence_dir, target, ident.session, listener, wait)
    _record_finding(ctx, "deserialization", url, confirmed, "Critical" if confirmed else "")
    return {"ok": True, "confirmed": confirmed, "url": url}


def _h_record_note(ctx: Context, key: str, value) -> dict:
    ctx.state.note(key, value)
    return {"ok": True, "noted": key}


def _h_finish(ctx: Context, summary: str = "") -> dict:
    return {"ok": True, "finished": True, "summary": summary}


# --------------------------------------------------------------------------- #
# Catalog
# --------------------------------------------------------------------------- #
BUILTIN_CHECK_PLUGINS = {
    "access_control", "blind_oast", "business_logic", "csrf", "deserialization",
    "idor", "idor_semantic", "jwt", "race_condition", "reflected_xss", "sqli",
}


def _infer_required_args(handler: Callable) -> set[str]:
    try:
        params = list(inspect.signature(handler).parameters.values())[1:]
    except (TypeError, ValueError):
        return set()
    return {
        p.name for p in params
        if p.default is inspect.Parameter.empty
        and p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    }


def check_tool_prerequisites(tool_name: str, ctx: Context | None, args: dict | None = None) -> tuple[bool, str]:
    """Deterministically verify runtime prerequisites and argument shape before execution."""
    if ctx is None:
        return True, ""
    args = args if isinstance(args, dict) else {}

    if tool_name == "recon_crawl":
        start = args.get("start_url") or getattr(ctx.config, "start_url", "") or ctx.target_profile.get("start_url", "")
        if not start:
            return False, "missing prerequisite: no start_url configured or provided"

    elif tool_name == "create_identity":
        if not (args.get("register_spec") or ctx.target_profile.get("register_spec")):
            return False, "missing prerequisite: no register_spec provided or in target profile"

    elif tool_name == "login_identity":
        if not (args.get("login_spec") or ctx.target_profile.get("login_spec")):
            return False, "missing prerequisite: no login_spec provided or in target profile"

    elif tool_name in ("check_idor", "check_idor_semantic"):
        atk_label = str(args.get("attacker_label", "A"))
        vic_label = str(args.get("victim_label", "B"))
        if atk_label == vic_label:
            return False, "invalid args: attacker_label and victim_label must be different identities"
        if not ctx.accounts.get(atk_label) or not ctx.accounts.get(vic_label):
            return False, f"missing prerequisite: need identities {atk_label!r} and {vic_label!r} created/logged-in first"

    elif tool_name == "check_jwt":
        label = str(args.get("session_label") or "")
        caps = ctx.accounts.session_capabilities() if hasattr(ctx.accounts, "session_capabilities") else {}
        if label:
            info = caps.get(label)
            if not info or (not info.get("has_jwt") and not args.get("cookie_name")):
                return False, f"missing prerequisite: no JWT found in session {label!r}; authenticate or pick a session with a JWT first"
        elif not any(v.get("has_jwt") for v in caps.values()) and not args.get("cookie_name"):
            return False, "missing prerequisite: no JWT found in any active session; login first or choose a non-JWT check"

    elif tool_name == "check_sqli":
        if not str(args.get("url") or "").strip() or not str(args.get("param") or "").strip():
            return False, "invalid args: check_sqli requires non-empty url and param"

    elif tool_name == "check_csrf":
        if not str(args.get("url") or "").strip():
            return False, "invalid args: check_csrf requires url"
        if "request_data" in args and not isinstance(args.get("request_data"), dict):
            return False, "invalid args: check_csrf request_data must be a JSON object"

    return True, ""


def build_toolbox(plugin_sha256: dict[str, str] | None = None,
                  plugin_errors: list[str] | None = None,
                  isolate_plugins: bool = True) -> dict[str, Tool]:
    tools = [
        Tool("recon_crawl", "Crawl the target from a start URL to map pages, forms, and parameters.",
             {"start_url": "optional; defaults to configured start", "max_pages": "int cap"},
             _h_crawl, risk_level=RISK_READ_ONLY),
        Tool("list_surface", "Show the attack surface discovered so far (pages, endpoints, identities, findings).",
             {}, _h_list_surface, risk_level=RISK_READ_ONLY),
        Tool("create_identity", "Register a new test account you own and keep its session under `label`.",
             {"label": "e.g. A or B", "register_spec": "optional form spec override",
              "login_spec": "optional login spec", "verify_spec": "optional email verification spec"},
             _h_create_identity, risk_level=RISK_AUTH),
        Tool("login_identity", "Authenticate an account under `label` using login_spec or profile credentials.",
             {"label": "identity label", "login_spec": "optional login spec override",
              "email": "optional account email/username", "password": "optional account password"},
             _h_login_identity, risk_level=RISK_AUTH),
        Tool("verify_session", "Verify whether identity `label` currently holds an active authenticated session.",
             {"label": "identity label", "verify_url": "optional protected URL",
              "expected_marker": "optional text expected when authed", "unauth_marker": "optional unauth text"},
             _h_verify_session, risk_level=RISK_READ_ONLY),
        Tool("check_idor", "Prove IDOR/BOLA: does attacker account read victim account's object? (both yours)",
             {"url_template": "URL with {id}", "victim_object_id": "id owned by victim",
              "ownership_marker": "string only victim's object contains",
              "attacker_label": "identity label", "victim_label": "identity label"},
             _h_check_idor, risk_level=RISK_READ_ONLY, prerequisites=("identities:2",)),
        Tool("check_idor_semantic", "Prove IDOR without a marker: attacker's response ~= victim's "
             "own response (dynamic fields neutralised). Also flags public-data exposure.",
             {"url": "victim's object URL", "attacker_label": "identity", "victim_label": "identity",
              "strip_keys": "optional json keys to ignore"},
             _h_check_idor_semantic, risk_level=RISK_READ_ONLY, prerequisites=("identities:2",)),
        Tool("check_blind_oast", "Prove BLIND injection (SSRF/XSS): plant a callback canary in a param "
             "and watch our listener for the target's out-of-band request.",
             {"url_template": "target URL with {oast} placeholder", "session_label": "identity",
              "method": "GET/POST", "wait": "seconds"},
             _h_check_blind_oast, risk_level=RISK_READ_ONLY),
        Tool("browser_handoff", "Use a real browser for JS/SPA login, then hand the auth cookies/JWT "
             "to a fast GuardedSession (needs Playwright).",
             {"label": "identity", "start_url": "login page", "actions": "list of browser steps"},
             _h_browser_handoff, risk_level=RISK_AUTH),
        Tool("check_access_control", "Does a low-priv/anon session receive sensitive data it shouldn't?",
             {"url": "endpoint", "sensitive_marker": "string proving a leak",
              "session_label": "identity to use"},
             _h_check_access_control, risk_level=RISK_READ_ONLY),
        Tool("check_reflected_xss", "Prove reflected XSS context safely (canary, no live payload spray).",
             {"url_template": "URL with {payload}", "session_label": "identity to use"},
             _h_check_reflected_xss, risk_level=RISK_READ_ONLY),
        Tool("http_request", "Low-level scope-checked HTTP request (building block for chains). "
             "Set heal=true for the self-correction loop on WAF/4xx/5xx.",
             {"url": "target url", "method": "GET/POST/...", "headers": "dict", "params": "dict",
              "json_body": "json", "data": "form", "session_label": "identity", "heal": "bool"},
             _h_http_request, risk_level=RISK_STATE_CHANGING),
        Tool("run_attack_chain", "Execute a multi-step dependency graph (leak -> reuse -> escalate). "
             "Each node: id, tool, args (may use ${var}), capture {var: result.path}, depends_on.",
             {"nodes": "list of step dicts"}, _h_run_attack_chain, risk_level=RISK_STATE_CHANGING),
        Tool("check_business_logic", "Abuse a workflow (e.g. negative quantity / price tamper) and "
             "flag if the server accepts it. url_template uses {value}.",
             {"url_template": "url with {value}", "good_value": "normal", "bad_value": "abusive",
              "numeric_field": "json field that shouldn't go negative"},
             _h_check_business_logic, risk_level=RISK_STATE_CHANGING),
        Tool("check_race_condition", "Fire a concurrent burst to break a single-use action "
             "(TOCTOU/locking flaw). Counts successes vs expected_max.",
             {"url": "endpoint", "method": "POST", "concurrency": "int",
              "success_marker": "string marking success", "expected_max": "allowed successes"},
             _h_check_race_condition, risk_level=RISK_STATE_CHANGING),
        Tool("check_deserialization", "Blind insecure-deserialization / object-injection via OAST: "
             "sends pickle/PHP/JSON payloads with a callback canary and watches the listener.",
             {"url": "sink endpoint", "method": "POST", "carry": "body|<field>", "wait": "seconds"},
             _h_check_deserialization, risk_level=RISK_STATE_CHANGING),
        Tool("record_note", "Save a note to persistent memory for later steps.",
             {"key": "string", "value": "any"}, _h_record_note, risk_level=RISK_READ_ONLY),
        Tool("finish", "Stop: the goal is met or no further safe action remains.",
             {"summary": "what you concluded"}, _h_finish, risk_level=RISK_READ_ONLY),
    ]
    for tool in tools:
        if not tool.required_args:
            tool.required_args = _infer_required_args(tool.handler)

    # Check modules opt into the plugin API by exporting TOOL_PLUGIN. Discovery
    # is independent of the orchestrator and does not require editing this list.
    pinned = plugin_sha256 or {}
    for module_info in pkgutil.iter_modules(checks.__path__):
        is_external = module_info.name not in BUILTIN_CHECK_PLUGINS
        module_path = (os.path.join(list(checks.__path__)[0], module_info.name, "__init__.py")
                       if module_info.ispkg else
                       os.path.join(list(checks.__path__)[0], module_info.name + ".py"))
        if is_external:
            try:
                with open(module_path, "rb") as stream:
                    actual_pin = hashlib.sha256(stream.read()).hexdigest()
            except OSError as exc:
                if plugin_errors is not None:
                    plugin_errors.append(f"checks.{module_info.name}: could not read plugin file: {exc}")
                continue
            expected_pin = str(pinned.get(module_info.name, "")).lower()
            if not re.fullmatch(r"[0-9a-f]{64}", expected_pin) or actual_pin != expected_pin:
                status = "unpinned" if not expected_pin else "SHA-256 mismatch"
                if plugin_errors is not None:
                    plugin_errors.append(
                        f"checks.{module_info.name}: {status}; plugin was not imported "
                        f"(current SHA-256: {actual_pin})")
                continue
            if isolate_plugins and not module_info.ispkg:
                from agent.plugin_worker import inspect_plugin_subprocess, run_plugin_subprocess
                try:
                    meta = inspect_plugin_subprocess(module_path)
                except Exception as exc:
                    if plugin_errors is not None:
                        plugin_errors.append(f"checks.{module_info.name}: plugin inspect failed: {exc}")
                    continue
                if not meta.get("has_plugin"):
                    continue
                plugin = {
                    "name": meta.get("name"),
                    "description": meta.get("description"),
                    "args": meta.get("args"),
                    "required_args": set(meta.get("required_args") or ()),
                    "risk_level": meta.get("risk_level", RISK_STATE_CHANGING),
                    "prerequisites": tuple(meta.get("prerequisites") or ()),
                    "handler": (lambda ctx, _mp=module_path, **kwargs:
                                run_plugin_subprocess(_mp, ctx, kwargs)),
                }
                _register_plugin_tool(tools, plugin, module_info.name)
                continue

        module = importlib.import_module(f"{checks.__name__}.{module_info.name}")
        plugin = getattr(module, "TOOL_PLUGIN", None)
        if plugin is None:
            continue
        _register_plugin_tool(tools, plugin, module_info.name)

    return {t.name: t for t in tools}


def _register_plugin_tool(tools: list[Tool], plugin: dict, module_name: str) -> None:
    required = {"name", "description", "args", "handler"}
    if not isinstance(plugin, dict):
        raise TypeError(f"invalid TOOL_PLUGIN in checks.{module_name}: expected a dict")
    missing = required - set(plugin)
    if missing:
        raise ValueError(f"invalid TOOL_PLUGIN in checks.{module_name}: missing {sorted(missing)}")
    if (not isinstance(plugin["name"], str) or not plugin["name"]
            or not isinstance(plugin["description"], str)
            or not isinstance(plugin["args"], dict)
            or any(not isinstance(key, str) or not isinstance(value, str)
                   for key, value in plugin["args"].items())
            or not callable(plugin["handler"])):
        raise TypeError(
            f"invalid TOOL_PLUGIN in checks.{module_name}: expected non-empty name/description, "
            "string args mapping, and callable handler")
    if any(tool.name == plugin["name"] for tool in tools):
        raise ValueError(f"duplicate tool name {plugin['name']!r} from checks.{module_name}")
    req_args = set(plugin.get("required_args") or ()) or _infer_required_args(plugin["handler"])
    risk = str(plugin.get("risk_level") or classify_action_risk(plugin["name"]))
    prereqs = tuple(plugin.get("prerequisites") or ())
    if plugin["name"] == "check_jwt" and "jwt" not in prereqs:
        prereqs = prereqs + ("jwt",)
    tools.append(Tool(
        plugin["name"], plugin["description"], plugin["args"], plugin["handler"],
        required_args=req_args, risk_level=risk, prerequisites=prereqs,
    ))


def catalog_text(toolbox: dict[str, Tool], ctx: Context | None = None) -> str:
    lines = []
    caps = (ctx.accounts.session_capabilities()
            if ctx is not None and hasattr(ctx.accounts, "session_capabilities")
            else {})
    has_jwt = any(v.get("has_jwt") for v in caps.values())
    ident_count = len(caps)
    for t in toolbox.values():
        req = sorted(t.required_args)
        args = ", ".join(f"{k}*" if k in req else k for k in t.args) or "(none)"
        note = ""
        if ctx is not None:
            if "jwt" in t.prerequisites and not has_jwt:
                note = " [UNAVAILABLE: needs JWT session]"
            elif "identities:2" in t.prerequisites and ident_count < 2:
                note = " [UNAVAILABLE: needs 2 identities]"
        lines.append(f"- {t.name}({args}) [{t.risk_level}]{note}: {t.description}")
    return "\n".join(lines)
