"""
poch — the poc-harness CLI.

A single entry point with subcommands, the way a real tool works:

    poch run        run the autonomous agent against an authorized target
    poch recon      map a target's attack surface (crawl only)
    poch report     build the Markdown report from an evidence directory
    poch scope      validate and show what a scope.yaml allows / blocks
    poch state      inspect an evidence/state.db (counts, findings, identities)
    poch oast       start a standalone out-of-band callback listener
    poch init       scaffold scope.yaml / agent.yaml / profile.json here
    poch selftest   run the offline self-tests
    poch version    show version + environment

Scope is always read from scope.yaml; nothing runs outside it.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

BANNER = r"""
  ___  ___  ___   _  _ __ _ _ _ _  ___ ______
 | _ \/ _ \/ __| | || / _` | '_| ' \/ -_|_-<_-<
 |  _/\___/\__|  |_||_\__,_|_| |_||_\___/__/__/   poc-harness {ver}
 |_|   the polite AI bug-bounty hunter | scope-locked | rate-limited | evidence-based
""".format(ver=__version__)


def _selftest_dir() -> str:
    """Locate the selftest package whether running from a git checkout or an
    installed wheel. Importing the package resolves it in both cases; the
    ROOT-relative path is only a last-resort fallback for odd layouts."""
    try:
        import selftest
        return os.path.dirname(os.path.abspath(selftest.__file__))
    except Exception:
        return os.path.join(ROOT, "selftest")


def _console():
    try:
        from rich.console import Console
        return Console()
    except Exception:
        return None


def _print_banner():
    c = _console()
    if c:
        c.print(BANNER, style="bold cyan")
    else:
        print(BANNER)


# --------------------------------------------------------------------------- #
# subcommands
# --------------------------------------------------------------------------- #
def cmd_run(args) -> int:
    from agent.config import Config
    from agent.runner import execute

    # Auto-discover config/profile in the current dir so `poch run` just works after `poch init`.
    config_path = args.config
    if not config_path and os.path.exists("agent.yaml"):
        config_path = "agent.yaml"
        print("using ./agent.yaml")
    cfg = Config.load(config_path)
    if args.scope: cfg.scope_path = args.scope
    if args.start_url: cfg.start_url = args.start_url
    if args.goal: cfg.goal = args.goal
    if args.provider: cfg.llm.provider = args.provider
    if args.model: cfg.llm.model = args.model
    if args.base_url: cfg.llm.base_url = args.base_url
    if args.evidence_dir:
        cfg.evidence_dir = args.evidence_dir
        cfg.state_path = os.path.join(args.evidence_dir, "state.db")
    if args.max_steps: cfg.limits.max_steps = args.max_steps
    if args.yes: cfg.autonomy.auto_approve = True

    profile = {}
    profile_path = args.profile or ("profile.json" if os.path.exists("profile.json") else None)
    if profile_path:
        if not args.profile:
            print("using ./profile.json")
        with open(profile_path, "r", encoding="utf-8") as f:
            profile = json.load(f)

    if not os.path.exists(cfg.scope_path):
        print(f"error: scope file not found: {cfg.scope_path}\n"
              f"       run 'poch init' to scaffold one, then edit it for your program.")
        return 2

    _print_banner()
    print(f"  program : {cfg.scope_path}")
    print(f"  brain   : {cfg.llm.provider} / {cfg.llm.model}")
    if cfg.llm.provider in ("claude", "openai"):
        print(f"  note    : cloud brain — target response data is sent to this provider")
    print(f"  goal    : {cfg.goal}")
    print(f"  autonomy: {'FULL-AUTO' if cfg.autonomy.auto_approve else 'human-in-the-loop'}\n")

    result = execute(cfg, profile, tui=args.tui)
    _render_result(result)
    return 0


def _render_result(result):
    c = _console()
    counts = result.get("counts", {})
    if c:
        from rich.table import Table
        t = Table(title="run complete", title_style="bold green")
        t.add_column("metric"); t.add_column("value", justify="right")
        for k in ("steps", "summary"):
            if k in result:
                t.add_row(k, str(result[k]))
        for k, v in counts.items():
            t.add_row(k, str(v))
        t.add_row("report", result.get("report", ""))
        c.print(t)
    else:
        print(json.dumps(result, indent=2, default=str))


def cmd_recon(args) -> int:
    from harness import load_scope, GuardedSession
    from agent.state import State
    from recon.crawler import crawl

    guard = load_scope(args.scope)
    state = State(args.state or os.path.join(args.evidence_dir, "state.db"))
    sess = GuardedSession(guard, args.evidence_dir, label="recon")
    print(f"crawling {args.start_url} (max {args.max_pages} pages, in-scope only)...")
    summary = crawl(sess, state, args.start_url, max_pages=args.max_pages)
    print(json.dumps(summary, indent=2))
    print("\n" + state.surface_summary())
    state.close()
    return 0


def cmd_report(args) -> int:
    import report
    md = report.build(args.evidence_dir)
    path = os.path.join(args.evidence_dir, "report.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(md)
    print(f"wrote {path} ({len(md)} chars)")
    return 0


def cmd_scope(args) -> int:
    from harness import load_scope, ScopeViolation
    guard = load_scope(args.scope)
    print(f"program : {guard.program}")
    print(f"in-scope: {', '.join(guard.in_scope)}")
    print(f"blocked : {', '.join(guard.out_scope) or '(none)'}")
    print(f"rate    : {guard.max_rps} req/s   destructive allowed: {guard.destructive_allowed}")
    samples = [(args.test or "", "GET")] if args.test else [
        ("https://" + guard.in_scope[0].replace("*.", "app.") + "/x", "GET"),
        ("https://example.com/", "GET"),
    ]
    print("\nsample decisions:")
    for url, method in samples:
        try:
            guard.check(url, method)
            print(f"  ALLOW  {method} {url}")
        except ScopeViolation as e:
            print(f"  DENY   {method} {url}\n           -> {e}")
    return 0


def cmd_state(args) -> int:
    import sqlite3
    if not os.path.exists(args.db):
        print(f"no state db at {args.db}")
        return 2
    db = sqlite3.connect(args.db)
    db.row_factory = sqlite3.Row
    def q(sql):
        return db.execute(sql).fetchall()
    for t in ("pages", "endpoints", "identities", "findings", "events"):
        n = q(f"SELECT COUNT(*) n FROM {t}")[0]["n"]
        print(f"  {t:12} {n}")
    print("\nfindings:")
    for r in q("SELECT check_name,confirmed,severity,url FROM findings ORDER BY ts"):
        mark = "CONFIRMED" if r["confirmed"] else "unconfirmed"
        print(f"  [{mark}] {r['check_name']} {r['severity']} {r['url']}")
    print("\nidentities:")
    for r in q("SELECT label,status,email FROM identities ORDER BY ts"):
        print(f"  {r['label']:8} {r['status']:14} {r['email']}")
    db.close()
    return 0


def cmd_oast(args) -> int:
    from oast import OASTListener
    listener = OASTListener(args.bind, args.port, args.public_base or None).start()
    token, canary = listener.new_token("manual")
    print(f"OAST listener up at {listener.base_url}")
    print(f"plant this canary in a parameter and watch for a hit:\n    {canary}\n")
    print("waiting for callbacks (Ctrl+C to stop)...")
    import time
    try:
        seen = 0
        while True:
            hits = listener.hits(token)
            for h in hits[seen:]:
                print(f"  HIT  {h['ts']}  {h['method']} {h['path']}  from {h['from']}")
            seen = len(hits)
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nstopped.")
    finally:
        listener.stop()
    return 0


def cmd_init(args) -> int:
    interactive = sys.stdin and sys.stdin.isatty() and not args.defaults
    if interactive:
        print("Let's set up a program (press Enter to accept the [default]).\n")
        prog = input("  Program name            : ").strip() or "CHANGE ME"
        hosts = input("  In-scope host(s)        [example.com,*.example.com]: ").strip() or "example.com,*.example.com"
        start = input("  Start URL               [https://CHANGE-ME/]: ").strip() or "https://CHANGE-ME/"
        brain = (input("  Brain (ollama/claude/openai) [ollama]: ").strip() or "ollama").lower()
        host_list = [h.strip() for h in hosts.split(",") if h.strip()]
        model = {"ollama": "qwen35-9b-256k:latest", "claude": "claude-opus-5",
                 "openai": "gpt-4o"}.get(brain, "qwen35-9b-256k:latest")
        targets = {
            "scope.yaml": _fill_scope(prog, host_list),
            "agent.yaml": _fill_agent(start, brain, model),
            "profile.json": _fill_profile(start),
        }
    else:
        targets = {
            "scope.yaml": _SCOPE_TEMPLATE,
            "agent.yaml": _read_example("agent.yaml.example", _AGENT_TEMPLATE),
            "profile.json": _read_example("target_profile.example.json", _PROFILE_TEMPLATE),
        }
    print()
    for name, content in targets.items():
        if os.path.exists(name) and not args.force:
            print(f"  skip   {name} (exists; use --force to overwrite)")
            continue
        with open(name, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"  wrote  {name}")
    if not interactive:
        print("\n  (edit scope.yaml + agent.yaml for YOUR program before running)")
    print("\nnext: double-check scope.yaml, then run:  poch run")
    return 0


def cmd_demo(args) -> int:
    import subprocess
    _print_banner()
    print("Running the agent end-to-end against a SAFE built-in target "
          "(loopback mock, no config, no API key)...\n")
    cmd = [sys.executable, os.path.join(_selftest_dir(), "run_agent_selftest.py")]
    if not args.no_tui:
        cmd.append("--tui")
    return subprocess.run(cmd).returncode


def cmd_doctor(args) -> int:
    import importlib.util as u
    import shutil
    _print_banner()
    ok = "  [ok] "
    warn = "  [--] "
    print("environment:")
    print(f"{ok}python {sys.version.split()[0]}")
    for mod, note in [("rich", "nicer output + TUI"), ("httpx", "race-condition checks"),
                      ("lxml", "crawler"), ("anthropic", "Claude brain"),
                      ("openai", "OpenAI brain"), ("playwright", "SPA browser handoff")]:
        present = u.find_spec(mod) is not None
        tag = ok if present else warn
        fix = "" if present else f"  -> pip install {mod}" + (" && playwright install chromium"
                                                              if mod == "playwright" else "")
        print(f"{tag}{mod:11} ({note}){fix}")

    # local brain
    reach = False
    try:
        import requests
        requests.get("http://localhost:11434/api/tags", timeout=1.5)
        reach = True
    except Exception:
        pass
    print(f"{ok if reach else warn}ollama {'reachable' if reach else 'not reachable'} "
          f"(http://localhost:11434)" + ("" if reach else "  -> start Ollama, or use --provider claude"))

    # PATH / launcher
    print("\nlauncher:")
    on_path = shutil.which("poch")
    if on_path:
        print(f"{ok}`poch` is on PATH ({on_path})")
    else:
        print(f"{warn}bare `poch` is NOT on PATH")
        print("       use  .\\poch <command>  (Windows) or  python poch.py <command>")
        print("       or add Python's Scripts dir to PATH to enable the bare `poch` command")

    # config files present?
    print("\nproject:")
    for f in ("scope.yaml", "agent.yaml", "profile.json"):
        print(f"{ok if os.path.exists(f) else warn}{f}" +
              ("" if os.path.exists(f) else "  -> run: poch init"))
    return 0


def cmd_selftest(args) -> int:
    import subprocess
    suites = {
        "agent": "run_agent_selftest.py",
        "features": "run_features_selftest.py",
        "advanced": "run_advanced_selftest.py",
        "security": "run_security_selftest.py",
        "browser": "run_browser_integration.py",
    }
    # `all` runs the offline suites; `browser` needs a real Playwright+Chromium and
    # is run explicitly (or skips gracefully if the browser isn't installed).
    offline = ["agent", "features", "advanced", "security"]
    which = offline if args.suite == "all" else [args.suite]
    sdir = _selftest_dir()
    rc = 0
    for name in which:
        print(f"\n=== selftest: {name} ===")
        r = subprocess.run([sys.executable, os.path.join(sdir, suites[name])])
        rc = rc or r.returncode
    print("\n" + ("ALL SUITES PASSED" if rc == 0 else "SOME SUITES FAILED"))
    return rc


def cmd_clean(args) -> int:
    import shutil
    d = args.evidence_dir
    if not os.path.exists(d):
        print(f"nothing to clean: {d} does not exist")
        return 0
    if not args.yes and sys.stdin and sys.stdin.isatty():
        ans = input(f"delete '{d}' (captured traffic, state DB, report)? [y/N] ").strip().lower()
        if ans not in ("y", "yes"):
            print("aborted.")
            return 1
    shutil.rmtree(d)
    print(f"removed {d}")
    return 0


def cmd_version(args) -> int:
    _print_banner()
    import importlib.util as u
    def have(n): return "yes" if u.find_spec(n) else "no"
    print(f"  version    {__version__}")
    print(f"  python     {sys.version.split()[0]}")
    print(f"  rich       {have('rich')}    httpx {have('httpx')}    lxml {have('lxml')}")
    print(f"  anthropic  {have('anthropic')}    openai {have('openai')}")
    print(f"  playwright {have('playwright')}  (optional, for SPA browser handoff)")
    ollama = "unknown"
    try:
        import requests
        requests.get("http://localhost:11434/api/tags", timeout=1.5)
        ollama = "reachable"
    except Exception:
        ollama = "not reachable"
    print(f"  ollama     {ollama} (http://localhost:11434)")
    return 0


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="poch", description="poc-harness — autonomous, scope-locked AI pentest agent.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Scope is read from scope.yaml. The agent cannot touch anything it doesn't authorize.")
    p.add_argument("-V", "--version", action="version", version=f"poch {__version__}")
    sub = p.add_subparsers(dest="cmd", metavar="<command>")

    r = sub.add_parser("run", help="run the autonomous agent against an authorized target")
    r.add_argument("--config"); r.add_argument("--scope"); r.add_argument("--start-url", dest="start_url")
    r.add_argument("--goal"); r.add_argument("--provider"); r.add_argument("--model")
    r.add_argument("--base-url", dest="base_url"); r.add_argument("--evidence-dir", dest="evidence_dir")
    r.add_argument("--max-steps", dest="max_steps", type=int)
    r.add_argument("--yes", action="store_true", help="auto-approve sensitive actions (full-auto)")
    r.add_argument("--tui", action="store_true", help="live dashboard")
    r.add_argument("--profile", help="target profile JSON")
    r.set_defaults(func=cmd_run)

    rc = sub.add_parser("recon", help="map a target's attack surface (crawl only)")
    rc.add_argument("start_url", help="where to begin crawling")
    rc.add_argument("--scope", default="scope.yaml")
    rc.add_argument("--evidence-dir", dest="evidence_dir", default="evidence")
    rc.add_argument("--state"); rc.add_argument("--max-pages", dest="max_pages", type=int, default=25)
    rc.set_defaults(func=cmd_recon)

    rp = sub.add_parser("report", help="build the Markdown report from an evidence dir")
    rp.add_argument("evidence_dir", nargs="?", default="evidence")
    rp.set_defaults(func=cmd_report)

    sc = sub.add_parser("scope", help="validate and show what a scope.yaml allows/blocks")
    sc.add_argument("--scope", default="scope.yaml")
    sc.add_argument("--test", help="a URL to test against the scope")
    sc.set_defaults(func=cmd_scope)

    st = sub.add_parser("state", help="inspect an evidence/state.db")
    st.add_argument("db", nargs="?", default=os.path.join("evidence", "state.db"))
    st.set_defaults(func=cmd_state)

    oa = sub.add_parser("oast", help="start a standalone out-of-band callback listener")
    oa.add_argument("--bind", default="127.0.0.1"); oa.add_argument("--port", type=int, default=0)
    oa.add_argument("--public-base", dest="public_base", default="")
    oa.set_defaults(func=cmd_oast)

    ini = sub.add_parser("init", help="scaffold scope.yaml / agent.yaml / profile.json here")
    ini.add_argument("--force", action="store_true", help="overwrite existing files")
    ini.add_argument("--defaults", action="store_true", help="skip prompts, write templates")
    ini.set_defaults(func=cmd_init)

    dm = sub.add_parser("demo", help="run the agent against a safe built-in target (no config)")
    dm.add_argument("--no-tui", dest="no_tui", action="store_true", help="plain output, no dashboard")
    dm.set_defaults(func=cmd_demo)

    dr = sub.add_parser("doctor", help="check environment + setup and suggest fixes")
    dr.set_defaults(func=cmd_doctor)

    cl = sub.add_parser("clean", help="delete an evidence directory (traffic, state, report)")
    cl.add_argument("evidence_dir", nargs="?", default="evidence")
    cl.add_argument("--yes", action="store_true", help="don't prompt")
    cl.set_defaults(func=cmd_clean)

    sel = sub.add_parser("selftest", help="run the self-tests (all = the offline suites)")
    sel.add_argument("suite", nargs="?", default="all",
                     choices=["all", "agent", "features", "advanced", "security", "browser"])
    sel.set_defaults(func=cmd_selftest)

    v = sub.add_parser("version", help="show version + environment")
    v.set_defaults(func=cmd_version)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        _print_banner()
        print("getting started:")
        print("  poch demo      see it work on a safe built-in target (no setup)")
        print("  poch doctor    check your environment + setup")
        print("  poch init      set up your program (scope + config), then just:")
        print("  poch run       run the agent (auto-uses ./agent.yaml + ./profile.json)")
        print("\n(on Windows use  .\\poch <command>  if the bare `poch` isn't found)\n")
        parser.print_help()
        return 0
    return args.func(args)


# --------------------------------------------------------------------------- #
# init templates
# --------------------------------------------------------------------------- #
def _read_example(name, fallback):
    path = os.path.join(ROOT, name)
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    return fallback


def _fill_scope(program, hosts):
    host_yaml = "\n".join(f'  - "{h}"' for h in hosts)
    return (f'# AUTHORIZATION CONTRACT - generated by `poch init`. Verify before running.\n'
            f'program: "{program}"\npolicy_url: ""\n'
            f'authorization: >\n  Testing limited to the in-scope hosts below, '
            f"within the program's rules.\n\n"
            f"in_scope_hosts:\n{host_yaml}\n\nout_of_scope_hosts: []\n\n"
            f"rules:\n  max_requests_per_second: 2\n  destructive_allowed: false\n\n"
            f'test_accounts:\n  - id: "A"\n    note: "attacker account you own"\n'
            f'  - id: "B"\n    note: "victim account you own"\n')


def _fill_agent(start_url, provider, model):
    return (f'goal: "Map the attack surface and safely test for access-control (IDOR) issues."\n'
            f'start_url: "{start_url}"\nscope_path: "scope.yaml"\n'
            f'evidence_dir: "evidence"\nstate_path: "evidence/state.db"\n'
            f'llm:\n  provider: "{provider}"\n  model: "{model}"\n'
            f'  base_url: "http://localhost:11434"\n'
            f'limits:\n  max_steps: 40\nautonomy:\n  auto_approve: false\n')


def _fill_profile(start_url):
    return json.dumps({
        "start_url": start_url,
        "email_provider": "mock",
        "register_spec": {"url": start_url.rstrip("/") + "/register", "method": "POST",
                          "fields": {"email": "{email}", "password": "{password}"},
                          "success_status": [200, 302]},
    }, indent=2) + "\n"


_SCOPE_TEMPLATE = """# AUTHORIZATION CONTRACT — fill this from the program's policy page.
# The harness refuses to send a request until this is correct. One file per program.
program: "CHANGE ME (program name)"
policy_url: ""
authorization: >
  Describe your authorization here (public program, private invite, etc).

in_scope_hosts:
  - "example.com"
  - "*.example.com"

out_of_scope_hosts: []

rules:
  max_requests_per_second: 2
  destructive_allowed: false

test_accounts:
  - id: "A"
    note: "attacker account you own"
  - id: "B"
    note: "victim account you own"
"""

_AGENT_TEMPLATE = """goal: "Map the attack surface and safely test for access-control (IDOR) issues."
start_url: "https://CHANGE-ME/"
scope_path: "scope.yaml"
evidence_dir: "evidence"
state_path: "evidence/state.db"
llm:
  provider: "ollama"
  model: "qwen35-9b-256k:latest"
  base_url: "http://localhost:11434"
limits:
  max_steps: 40
autonomy:
  auto_approve: false
"""

_PROFILE_TEMPLATE = """{
  "start_url": "https://CHANGE-ME/",
  "email_provider": "mock",
  "register_spec": {"url": "https://CHANGE-ME/register", "method": "POST",
                    "fields": {"email": "{email}", "password": "{password}"}, "success_status": [200, 302]}
}
"""


if __name__ == "__main__":
    sys.exit(main())
