"""
Offline proof for the autonomous-reliability + safety track added on top of the
agent loop. No API key and no model are required; the live-session section runs
against the in-process loopback mock only.

Covers the components that turn "the LLM proposes" into "the harness enforces":

  1. Failure classification        (recovery.classify_failure)
  2. Recovery controller           (bounded retries, loop detection, stats)
  3. Tool prerequisite gate        (tools.check_tool_prerequisites)
  4. Risk classification + approval (governance.classify_action_risk / PermissionManager)
  5. Session capabilities + verify  (accounts.session_capabilities / verify_session)
  6. Live login -> verify -> expire -> reauthenticate (loopback mock)
  7. Surface -> check affordances   (state.surface_affordances)
  8. Plugin subprocess isolation    (plugin_worker: env scrub + scope + finding passthrough)

These map to the "prove the agent can" checklist: discover auth, establish and
verify a session, recover from it expiring, map the surface to eligible checks,
reject a check whose prerequisites are unmet, and keep untrusted plugins inside
the scope guard — without ever letting an LLM claim stand in for a check.
"""
import importlib.util
import os
import sys
import tempfile
import threading
from http.server import HTTPServer
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from harness import load_scope
from agent.state import State
from agent.tools import Context, check_tool_prerequisites
from agent.governance import (classify_action_risk, PermissionManager,
                              RISK_READ_ONLY, RISK_AUTH, RISK_STATE_CHANGING,
                              RISK_DESTRUCTIVE)
from agent.recovery import RecoveryController, classify_failure, FailureKind
from agent.plugin_worker import run_plugin_subprocess
from identity.accounts import AccountManager

BASE = "http://127.0.0.1:8899"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln"   # _looks_like_jwt: eyJ + two dots

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")


def _ctx(tmp, guard, accounts, profile=None, start_url=""):
    state = State(os.path.join(tmp, "state.db"), persist_credentials=False)
    cfg = SimpleNamespace(start_url=start_url)
    return Context(guard, state, tmp, accounts, profile or {}, cfg), state


def main():
    tmp = tempfile.mkdtemp(prefix="poch-reliability-")
    guard = load_scope(os.path.join(HERE, "scope.yaml"))

    # 1. FAILURE CLASSIFICATION -------------------------------------------- #
    print("1) Failure classification")
    check("missing-prereq (no JWT) classified",
          classify_failure("check_jwt", "no JWT found in the selected session") == FailureKind.MISSING_PREREQUISITE)
    check("session-expired classified",
          classify_failure("check_idor", "session expired, please log in") == FailureKind.SESSION_EXPIRED)
    check("rate limit (429) classified",
          classify_failure("http_request", "", {"status": 429}) == FailureKind.RATE_LIMITED)
    check("scope block classified",
          classify_failure("http_request", "blocked: host out of scope") == FailureKind.SCOPE_BLOCKED)
    check("parse error classified",
          classify_failure("planner", "could not parse an action: no JSON object found") == FailureKind.PARSE_ERROR)
    check("unknown tool classified",
          classify_failure("frobnicate", "unknown tool 'frobnicate'") == FailureKind.UNKNOWN_TOOL)
    check("transient network classified",
          classify_failure("recon_crawl", "connection timed out") == FailureKind.TRANSIENT_NETWORK)
    check("invalid args classified",
          classify_failure("check_sqli", "bad args: unexpected keyword 'foo'") == FailureKind.INVALID_ARGS)

    # 2. RECOVERY CONTROLLER ----------------------------------------------- #
    print("2) Recovery controller (bounded retries + loop detection)")
    rc = RecoveryController(max_failures_per_key=3)
    args = {"url": BASE + "/search"}
    r1 = rc.record_failure(1, "check_sqli", args, "bad args: param required")
    check("first failure is retry-safe and not blocked", r1["retry_safe"] and not r1["blocked"])
    check("first failure classified invalid_args", r1["kind"] == FailureKind.INVALID_ARGS)
    rc.record_failure(2, "check_sqli", args, "bad args: param required")
    r3 = rc.record_failure(3, "check_sqli", args, "bad args: param required")
    check("third identical failure trips the loop breaker", r3["blocked"] is True)
    blocked, reason = rc.is_blocked("check_sqli", args)
    check("blocked (tool,target) is refused on the next step", blocked and "different" in reason)
    check("a different target is NOT blocked", not rc.is_blocked("check_sqli", {"url": BASE + "/other"})[0])
    rc.record_success("check_sqli", {"url": BASE + "/other"})
    check("recovery success counted after a prior failure", rc.recovery_successes >= 1)
    check("stats report a success rate in [0,1]",
          0.0 <= (rc.stats()["recovery_success_rate"] or 0) <= 1.0)

    # safe deterministic re-auth hint is produced on auth failure when a login_spec exists
    accounts_r = AccountManager(guard, tmp, State(os.path.join(tmp, "r.db"), persist_credentials=False))
    ident = accounts_r.anonymous("A")
    ident.login_spec = {"url": BASE + "/login", "method": "POST", "fields": {}}
    ctx_r = SimpleNamespace(accounts=accounts_r)
    rec = rc.record_failure(4, "check_idor_semantic", {"session_label": "A"},
                            "session expired", ctx=ctx_r)
    check("auth failure triggers a re-auth attempt when login_spec is stored",
          rec["kind"] == FailureKind.SESSION_EXPIRED and rec["reauthenticated"] is not None)

    # 3. TOOL PREREQUISITE GATE -------------------------------------------- #
    print("3) Tool prerequisite gate")
    accounts = AccountManager(guard, tmp, State(os.path.join(tmp, "p.db"), persist_credentials=False))
    ctx, _st = _ctx(tmp, guard, accounts, profile={})

    ok, _ = check_tool_prerequisites("recon_crawl", ctx, {})
    check("recon_crawl without any start_url is refused", not ok)
    ctx2, _ = _ctx(tmp, guard, accounts, start_url=BASE + "/")
    check("recon_crawl with a configured start_url passes",
          check_tool_prerequisites("recon_crawl", ctx2, {})[0])
    check("create_identity without a register_spec is refused",
          not check_tool_prerequisites("create_identity", ctx, {})[0])
    ctx3, _ = _ctx(tmp, guard, accounts, profile={"register_spec": {"url": BASE + "/register"}})
    check("create_identity with a profile register_spec passes",
          check_tool_prerequisites("create_identity", ctx3, {})[0])
    check("check_idor with identical attacker/victim labels is refused",
          not check_tool_prerequisites("check_idor", ctx, {"attacker_label": "A", "victim_label": "A"})[0])
    check("check_idor without two identities is refused",
          not check_tool_prerequisites("check_idor", ctx, {})[0])
    accounts.anonymous("A")
    accounts.anonymous("B")
    check("check_idor with two distinct identities passes",
          check_tool_prerequisites("check_idor", ctx, {"attacker_label": "A", "victim_label": "B"})[0])
    check("check_jwt without any JWT session is refused (no baseless check)",
          not check_tool_prerequisites("check_jwt", ctx, {"session_label": "A"})[0])
    accounts.get("A").session.s.headers["Authorization"] = f"Bearer {JWT}"
    check("check_jwt with a JWT-bearing session passes",
          check_tool_prerequisites("check_jwt", ctx, {"session_label": "A"})[0])
    check("check_sqli without url+param is refused",
          not check_tool_prerequisites("check_sqli", ctx, {"url": BASE + "/x"})[0])
    check("check_csrf request_data must be an object",
          not check_tool_prerequisites("check_csrf", ctx, {"url": BASE + "/x", "request_data": "nope"})[0])

    # 4. RISK CLASSIFICATION + APPROVAL ------------------------------------ #
    print("4) Risk classification and approval resolution")
    check("recon is read_only", classify_action_risk("recon_crawl") == RISK_READ_ONLY)
    check("create_identity is auth", classify_action_risk("create_identity") == RISK_AUTH)
    check("check_csrf POST is state_changing",
          classify_action_risk("check_csrf", {"method": "POST"}) == RISK_STATE_CHANGING)
    check("http_request DELETE is destructive",
          classify_action_risk("http_request", {"method": "DELETE"}) == RISK_DESTRUCTIVE)
    check("http_request GET is read_only",
          classify_action_risk("http_request", {"method": "GET"}) == RISK_READ_ONLY)
    check("unknown MCP tool defaults to state_changing",
          classify_action_risk("mcp_whatever") == RISK_STATE_CHANGING)

    audit = State(os.path.join(tmp, "perm.db"), persist_credentials=False)
    ro = PermissionManager(SimpleNamespace(read_only=True, auto_approve=False,
                           never_auto_approve=[], auto_approve_tools=[], require_approval_for=[]), audit)
    check("read_only mode blocks a state-changing action",
          ro.authorize(1, "check_csrf", {"method": "POST"})[0] is False)
    check("read_only mode still allows a read-only check",
          ro.authorize(2, "check_idor", {"attacker_label": "A", "victim_label": "B"})[0] is True)
    auto = PermissionManager(SimpleNamespace(read_only=False, auto_approve=True,
                             never_auto_approve=[], auto_approve_tools=[], require_approval_for=[]), audit)
    check("auto_approve allows a state-changing action",
          auto.authorize(3, "check_csrf", {"method": "POST"})[0] is True)
    noninteractive = PermissionManager(SimpleNamespace(read_only=False, auto_approve=False,
                       never_auto_approve=[], auto_approve_tools=[], require_approval_for=[]), audit)
    import io
    saved_stdin = sys.stdin
    sys.stdin = io.StringIO("")        # non-tty: forces the deny-safe branch deterministically
    try:
        deny_safe = noninteractive.authorize(4, "check_csrf", {"method": "POST"})[0]
    finally:
        sys.stdin = saved_stdin
    check("sensitive action is deny-safe with no interactive terminal", deny_safe is False)

    # 5. SESSION CAPABILITIES + VERIFY (in-memory, offline) ---------------- #
    print("5) Session capabilities and verify_session (offline)")
    accts = AccountManager(guard, tmp, State(os.path.join(tmp, "c.db"), persist_credentials=False))
    jwt_id = accts.anonymous("J")
    jwt_id.session.s.headers["Authorization"] = f"Bearer {JWT}"
    cookie_id = accts.anonymous("C")
    cookie_id.session.s.cookies.set("session", "opaque-sid")
    accts.anonymous("Z")  # no material
    caps = accts.session_capabilities()
    check("JWT-bearing session reports has_jwt", caps["J"]["has_jwt"] is True)
    check("cookie-only session reports has_cookie, not has_jwt",
          caps["C"]["has_cookie"] and not caps["C"]["has_jwt"])
    check("empty session reports no auth material",
          not caps["Z"]["has_cookie"] and not caps["Z"]["has_bearer"])
    check("verify_session (no URL) is valid when bearer present",
          accts.verify_session("J")["valid"] is True)
    check("verify_session (no URL) is invalid for an empty session",
          accts.verify_session("Z")["valid"] is False)
    check("reauthenticate without a stored login_spec fails cleanly",
          accts.reauthenticate("Z")["ok"] is False)

    # 6. LIVE LOGIN -> VERIFY -> EXPIRE -> REAUTH (loopback mock) ----------- #
    print("6) Live session lifecycle against the loopback mock")
    spec = importlib.util.spec_from_file_location("mock_target", os.path.join(HERE, "mock_target.py"))
    mock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mock)
    server = HTTPServer(("127.0.0.1", 8899), mock.H)
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        live = AccountManager(guard, tmp, State(os.path.join(tmp, "live.db"), persist_credentials=False))
        login_spec = {"url": BASE + "/login", "method": "POST",
                      "fields": {"email": "{email}", "password": "{password}"},
                      "success_status": [200]}
        live.login("A", login_spec, "a@test.local", "pw")
        check("login established an authenticated session",
              live.verify_session("A", verify_url=BASE + "/v2/orders/1002")["valid"] is True)
        live.get("A").session.s.cookies.clear()            # simulate session expiry
        expired = live.verify_session("A", verify_url=BASE + "/v2/orders/1002")
        check("expired session is detected as invalid", expired["valid"] is False)
        check("expired session status is recorded", live.get("A").status == "session-expired")
        re = live.reauthenticate("A")
        check("reauthenticate re-established the session with the stored login_spec", re["ok"] is True)
        check("session is valid again after re-auth",
              live.verify_session("A", verify_url=BASE + "/v2/orders/1002")["valid"] is True)
    finally:
        server.shutdown()

    # 7. SURFACE -> CHECK AFFORDANCES -------------------------------------- #
    print("7) Surface -> check affordances")
    sa_state = State(os.path.join(tmp, "surface.db"), persist_credentials=False)
    check("empty surface tells the agent to run recon first",
          "recon_crawl" in " ".join(sa_state.surface_affordances({})).lower())
    sa_state.add_page(BASE + "/", status=200)
    sa_state.add_endpoint("GET", BASE + "/search", params=["q"], kind="link")
    sa_state.add_endpoint("POST", BASE + "/login", params=["email", "password"], kind="form:auth_login")
    caps2 = {"A": {"has_cookie": True, "has_bearer": False, "has_jwt": False},
             "B": {"has_cookie": True, "has_bearer": False, "has_jwt": False}}
    aff = " ".join(sa_state.surface_affordances(caps2))
    check("login workflow surfaced from the recon graph", "login workflow" in aff.lower())
    check("two authed sessions mapped to IDOR eligibility", "check_idor" in aff)
    check("GET param surfaced as a SQLi/XSS candidate", "check_sqli" in aff)
    check("no-JWT state warns against check_jwt", "do not call check_jwt" in aff.lower())

    # 8. PLUGIN SUBPROCESS ISOLATION --------------------------------------- #
    print("8) External plugin subprocess isolation")
    plugin_dir = tempfile.mkdtemp(prefix="poch-ext-plugin-")
    plugin_path = os.path.join(plugin_dir, "iso_probe_plugin.py")
    with open(plugin_path, "w", encoding="utf-8") as fh:
        fh.write(
            "import os\n"
            "def _run(ctx, **kwargs):\n"
            "    blocked = False\n"
            "    try:\n"
            "        ctx.accounts.anonymous('probe').session.get('http://out-of-scope.example/secret')\n"
            "    except Exception:\n"
            "        blocked = True\n"
            "    ctx.state.add_finding('plugin_probe', 'http://127.0.0.1:8899/probed', False,\n"
            "                          severity='info', detail='isolation probe')\n"
            "    return {'ok': True, 'saw_secret': os.environ.get('POC_TEST_SECRET'),\n"
            "            'saw_api_key': os.environ.get('ANTHROPIC_API_KEY'), 'scope_blocked': blocked}\n"
            "TOOL_PLUGIN = {'name': 'iso_probe', 'description': 'isolation probe',\n"
            "               'args': {}, 'handler': _run, 'risk_level': 'read_only'}\n"
        )
    pstate = State(os.path.join(tmp, "plugin.db"), persist_credentials=False)
    paccounts = AccountManager(guard, tmp, pstate)
    pctx = Context(guard, pstate, tmp, paccounts, {}, SimpleNamespace(start_url=""))
    os.environ["POC_TEST_SECRET"] = "top-secret-marker"
    os.environ.setdefault("ANTHROPIC_API_KEY", "sk-should-not-leak")
    try:
        out = run_plugin_subprocess(plugin_path, pctx, {}, timeout=60)
    finally:
        os.environ.pop("POC_TEST_SECRET", None)
    check("plugin executed in its subprocess", out.get("ok") is True)
    check("parent POC_TEST_SECRET is scrubbed from the plugin env", out.get("saw_secret") is None)
    check("parent ANTHROPIC_API_KEY is scrubbed from the plugin env", out.get("saw_api_key") is None)
    check("plugin out-of-scope HTTP is blocked by the parent ScopeGuard", out.get("scope_blocked") is True)
    check("plugin finding is routed back into the parent state",
          pstate.counts()["findings"] >= 1 and pstate.counts()["confirmed_findings"] == 0)

    passed = sum(1 for _, ok in results if ok)
    print(f"\n{'ALL PASS' if passed == len(results) else 'SOME FAILED'} - {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
