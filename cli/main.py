"""
poch — the poc-harness CLI.

A single entry point with subcommands, the way a real tool works:

    poch run        run the autonomous agent against an authorized target (live TUI by default)
    poch recon      map a target's attack surface (crawl only)
    poch report     build the Markdown report from an evidence directory
    poch scope      validate and show what a scope.yaml allows / blocks
    poch state      inspect an evidence/state.db (counts, findings, identities)
    poch oast       start a standalone out-of-band callback listener
    poch init       scaffold scope.yaml / agent.yaml / profile.json here
    poch demo       run the offline end-to-end demo against the bundled mock
    poch selftest   run the offline self-tests
    poch version    show version + environment

Scope is always read from scope.yaml; nothing runs outside it.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from urllib.parse import urlparse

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


def _console(stderr=False):
    try:
        from rich.console import Console
        return Console(stderr=stderr)
    except Exception:
        return None


def _message(level, message, *, style="cyan", stderr=False):
    """Print a consistent status line with a plain-text fallback."""
    console = _console(stderr=stderr)
    if console:
        console.print(f"[{style}]{level}[/] {message}")
    else:
        print(f"{level}: {message}", file=sys.stderr if stderr else sys.stdout)


def _section(title):
    console = _console()
    if console:
        console.rule(title, style="cyan")
    else:
        print(f"\n{title}\n{'-' * len(title)}")


def _error_details(exc):
    """Turn common setup/runtime failures into a short fix-oriented message."""
    if isinstance(exc, FileNotFoundError):
        path = exc.filename or str(exc)
        return f"File not found: {path}", "Check the path, or run poch init to create the default files."
    if isinstance(exc, PermissionError):
        return f"Permission denied: {exc.filename or exc}", "Choose a writable output directory or run from a folder you own."
    if isinstance(exc, json.JSONDecodeError):
        return (f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}",
                "Check the target profile JSON, then run poch doctor again.")
    if exc.__class__.__module__.startswith("yaml"):
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        return (f"Invalid YAML{where}: {getattr(exc, 'problem', None) or str(exc)}",
                "Check indentation and quoting in your config or scope file.")
    name = type(exc).__name__
    if name == "ScopeViolation":
        return f"Scope blocked the action: {exc}", "Review scope.yaml; add an asset only if your authorization covers it."
    if name in ("ConnectionError", "Timeout", "ConnectTimeout", "ReadTimeout"):
        return f"Could not reach a required service: {exc}", "Check the target URL, network connection, and selected model provider."
    return f"{name}: {exc}", "Run poch doctor for setup help. Set POCH_DEBUG=1 to show the traceback."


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
    from harness import load_scope

    # Auto-discover config/profile in the current dir so `poch run` just works after `poch init`.
    config_path = args.config
    if not config_path and os.path.exists("agent.yaml"):
        config_path = "agent.yaml"
        _message("Config", "using ./agent.yaml")
    if config_path and not os.path.isfile(config_path):
        _message("Error", f"config file not found: {config_path}", style="red", stderr=True)
        _message("Hint", "Pass --config PATH or run poch init in this project folder.", style="yellow", stderr=True)
        return 2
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
    if getattr(args, "read_only", False): cfg.autonomy.read_only = True
    if getattr(args, "dry_run", False): cfg.autonomy.dry_run = True

    profile = {}
    profile_path = args.profile or ("profile.json" if os.path.exists("profile.json") else None)
    if profile_path:
        if not args.profile:
            _message("Profile", "using ./profile.json")
        if not os.path.isfile(profile_path):
            _message("Error", f"profile file not found: {profile_path}", style="red", stderr=True)
            _message("Hint", "Pass --profile PATH or create profile.json with poch init.", style="yellow", stderr=True)
            return 2
        with open(profile_path, "r", encoding="utf-8") as f:
            profile = json.load(f)

    if not os.path.exists(cfg.scope_path):
        _message("Error", f"scope file not found: {cfg.scope_path}", style="red", stderr=True)
        _message("Hint", "Run poch init, then review the scope against the program policy.", style="yellow", stderr=True)
        return 2

    scope = load_scope(cfg.scope_path)
    start_url = cfg.start_url or profile.get("start_url", "")
    if not start_url:
        _message("Error", "no start URL is configured", style="red", stderr=True)
        _message("Hint", "Set start_url in agent.yaml/profile.json or pass --start-url URL.", style="yellow", stderr=True)
        return 2
    scope.check(start_url, "GET")

    _print_banner()
    _section("Run preflight")
    _message("Program", scope.program)
    _message("Scope", ", ".join(scope.in_scope))
    _message("Start", start_url)
    _message("Brain", f"{cfg.llm.provider} / {cfg.llm.model}")
    if cfg.llm.provider in ("claude", "openai"):
        _message(
            "Privacy",
            "target URLs, surface, and observations may be sent to this cloud provider "
            "(redaction/pseudonymization reduces exposure but is not complete anonymization; "
            "use --provider ollama to keep all data local)",
            style="yellow",
        )
    _message("Goal", cfg.goal)
    if cfg.autonomy.dry_run:
        _message("Mode", "dry-run enabled (active/state-changing tools will be planned only, not executed)", style="yellow")
    if cfg.autonomy.read_only or scope.read_only:
        _message("Mode", "read-only mode active (only GET/HEAD/OPTIONS and read-only tools allowed)", style="green")
    if cfg.autonomy.auto_approve:
        _message("Approvals", "automatic approval (--yes) is enabled: state-changing POST checks may execute without prompts", style="yellow")
    else:
        _message("Approvals", "sensitive actions will ask before running")
    print()

    from .output import finding_cursor
    finding_after = finding_cursor(cfg.state_path)
    result = execute(cfg, profile, tui=args.tui)
    _render_result(result, state_path=cfg.state_path, finding_after=finding_after)
    return 0


def _render_result(result, *, state_path=None, finding_after=None):
    from .output import render_run_result
    render_run_result(result, state_path=state_path, finding_after=finding_after)


def cmd_recon(args) -> int:
    from harness import load_scope, GuardedSession
    from agent.state import State
    from recon.crawler import crawl

    guard = load_scope(args.scope)
    state = State(args.state or os.path.join(args.evidence_dir, "state.db"))
    sess = GuardedSession(guard, args.evidence_dir, label="recon")
    _message("Crawling", f"{args.start_url} (up to {args.max_pages} pages; scope checked)")
    summary = crawl(sess, state, args.start_url, max_pages=args.max_pages)
    _section("Recon summary")
    print(f"Pages crawled:       {summary['pages_crawled']}")
    print(f"Forms found:         {summary['forms_found']}")
    print(f"Out-of-scope skipped:{summary['skipped_out_of_scope']:>5}")
    print(f"Queue remaining:     {summary['queue_remaining']}")
    print(f"Evidence:            {args.evidence_dir}")
    print(f"State:               {args.state or os.path.join(args.evidence_dir, 'state.db')}")
    _section("Discovered surface")
    print(state.surface_summary())
    state.close()
    return 0


def cmd_report(args) -> int:
    import report
    if not os.path.isdir(args.evidence_dir):
        _message("Error", f"evidence folder not found: {args.evidence_dir}", style="red", stderr=True)
        _message("Hint", "Run poch run or poch recon first, or pass the correct evidence folder.", style="yellow", stderr=True)
        return 2
    if not any(os.path.exists(os.path.join(args.evidence_dir, name))
               for name in ("verdicts.json", "evidence.jsonl")):
        _message("Warning", "no evidence files found; the report will be empty", style="yellow")
    md = report.build(args.evidence_dir)
    path = os.path.join(args.evidence_dir, "report.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(md)
    _message("Saved", f"{path} ({len(md):,} characters)", style="green")
    return 0


def cmd_scope(args) -> int:
    from harness import load_scope, ScopeViolation
    guard = load_scope(args.scope)
    _section(f"Scope for {guard.program}")
    print(f"Allowed hosts:       {', '.join(guard.in_scope)}")
    if getattr(guard, "browser_allowed_assets", None):
        print(f"Browser assets (RO): {', '.join(guard.browser_allowed_assets)}")
    print(f"Blocked hosts:       {', '.join(guard.out_scope) or '(none configured)'}")
    out_paths = getattr(guard, "out_paths", [])
    print(f"Blocked paths:       {', '.join(out_paths) or '(none configured)'}")
    print(f"Rate limit:          {guard.max_rps:g} requests/second")
    max_requests = getattr(guard, "max_requests", 0)
    print(f"Request budget:      {max_requests if max_requests else 'unlimited'}")
    print(f"Read-only mode:      {'enabled' if getattr(guard, 'read_only', False) else 'disabled (GET/POST allowed)'}")
    print(f"Destructive verbs:   {'allowed by config' if guard.destructive_allowed else 'blocked by default'}")
    print(f"Private IP targets:  {'explicitly allowed' if guard.allow_private_addresses else 'blocked'}")
    samples = [(args.test or "", "GET")] if args.test else [
        ("https://" + guard.in_scope[0].replace("*.", "app.") + "/x", "GET"),
        ("https://example.com/", "GET"),
    ]
    _section("Sample decision" if args.test else "Example decisions")
    blocked = False
    for url, method in samples:
        try:
            if args.test:
                addresses = guard.resolve_url(url, method)
                _message("ALLOW", f"{method} {url} -> {', '.join(addresses)}", style="green")
            else:
                guard.check(url, method)
                _message("ALLOW", f"{method} {url}", style="green")
        except ScopeViolation as e:
            blocked = True
            _message("BLOCK", f"{method} {url} - {e}", style="yellow")
    return 1 if args.test and blocked else 0


def cmd_state(args) -> int:
    import sqlite3
    if not os.path.exists(args.db):
        _message("No state database", args.db, style="yellow")
        _message("Hint", "Run poch run or poch recon to create project state.")
        return 2
    db = sqlite3.connect(args.db)
    db.row_factory = sqlite3.Row
    def q(sql):
        return db.execute(sql).fetchall()
    for t in ("pages", "endpoints", "identities", "findings", "events"):
        n = q(f"SELECT COUNT(*) n FROM {t}")[0]["n"]
        print(f"  {t:12} {n}")
    _section("Findings")
    for r in q("SELECT check_name,confirmed,severity,url FROM findings ORDER BY ts"):
        mark = "CONFIRMED" if r["confirmed"] else "unconfirmed"
        print(f"  [{mark}] {r['check_name']} {r['severity']} {r['url']}")
    _section("Test identities")
    for r in q("SELECT label,status,email FROM identities ORDER BY ts"):
        print(f"  {r['label']:8} {r['status']:14} {r['email']}")
    db.close()
    return 0


def cmd_mcp_verify(args) -> int:
    """Compare every configured MCP tool schema with its reviewed SHA-256 pin."""
    from agent.config import Config
    from agent.mcp_bridge import MCPToolBridge

    cfg = Config.load(args.config)
    if not cfg.mcp.enabled:
        _message("MCP disabled", "Set mcp.enabled: true in the selected config first.", style="yellow")
        return 2
    bridge = MCPToolBridge(
        cfg.mcp.servers,
        connect_timeout=cfg.mcp.connect_timeout_seconds,
        call_timeout=cfg.mcp.call_timeout_seconds,
        max_output_chars=cfg.mcp.max_output_chars,
    )
    try:
        result = {"tools": bridge.fingerprints, "errors": bridge.startup_errors}
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["tools"] and all(
            tool["status"] == "MATCH" for tool in result["tools"]
        ) and not result["errors"] else 1
    finally:
        bridge.close()


def cmd_plugin_verify(args) -> int:
    """Show and validate hashes for non-built-in check modules, without importing them."""
    import hashlib
    import pkgutil
    from pathlib import Path
    import checks
    from agent.config import Config
    from agent.tools import BUILTIN_CHECK_PLUGINS

    cfg = Config.load(args.config)
    entries = []
    root = Path(next(iter(checks.__path__)))
    for module in pkgutil.iter_modules(checks.__path__):
        if module.name in BUILTIN_CHECK_PLUGINS:
            continue
        source = (root / module.name / "__init__.py") if module.ispkg else (root / (module.name + ".py"))
        if not source.is_file():
            continue
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        pin = str(cfg.plugins.sha256.get(module.name, "")).lower()
        status = "MATCH" if pin == digest else "MISMATCH" if pin else "UNPINNED"
        entries.append({"module": module.name, "sha256": digest,
                        "pinned_sha256": pin or None, "status": status})
    print(json.dumps({"plugins": entries}, indent=2, ensure_ascii=False))
    return 0 if all(item["status"] == "MATCH" for item in entries) else 1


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


def _host_patterns(value):
    patterns = [part.strip() for part in value.split(",") if part.strip()]
    if not patterns:
        return None, "Enter at least one authorized host."
    for pattern in patterns:
        if "://" in pattern or any(ch.isspace() for ch in pattern):
            return None, f"{pattern!r} should be a host or host:port, without a URL or spaces."
        try:
            parsed = urlparse("//" + pattern)
            _ = parsed.port  # validates that a provided port is numeric and in range
        except ValueError:
            return None, f"{pattern!r} has an invalid port. Use host:port, such as app.example.com:8443."
        if not parsed.hostname or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            return None, f"{pattern!r} should contain only a host and optional port."
    return patterns, ""


def _ask_start_url():
    while True:
        value = input("  Starting URL (https://...): ").strip()
        parsed = urlparse(value)
        try:
            _ = parsed.port
            valid = (parsed.scheme in ("http", "https") and bool(parsed.hostname)
                     and not parsed.username and not parsed.password)
        except ValueError:
            valid = False
        if valid:
            return value
        _message("Try again", "Enter a complete http:// or https:// URL, including the host.", style="yellow")


def _interactive_setup():
    print("Create a per-program config. Only include assets covered by your written authorization.")
    print("scope.yaml is a technical boundary; it does not grant permission to test a target.\n")

    program = ""
    while not program:
        program = input("  Program name: ").strip()
        if not program:
            _message("Required", "Give this scope a recognizable program name.", style="yellow")

    start_url = _ask_start_url()
    parsed_start = urlparse(start_url)
    start_host = parsed_start.hostname or ""
    if ":" in start_host:
        start_host = f"[{start_host}]"
    if parsed_start.port:
        start_host = f"{start_host}:{parsed_start.port}"

    while True:
        host_text = input(f"  Authorized hosts, comma-separated [{start_host}]: ").strip() or start_host
        hosts, error = _host_patterns(host_text)
        if error:
            _message("Try again", error, style="yellow")
            continue
        from harness import ScopeGuard, ScopeViolation
        print("\n  Private-network targets are blocked unless you explicitly allow them.")
        private_answer = input("  Are these self-owned/local private targets? Allow private IPs? [y/N]: ").strip().lower()
        allow_private = private_answer in ("y", "yes")
        try:
            ScopeGuard({"program": program, "in_scope_hosts": hosts,
                        "rules": {"allow_private_addresses": allow_private}}).check(start_url, "GET")
        except ScopeViolation:
            _message("Start URL not covered", "Add its authorized host to the list, then try again.", style="yellow")
            continue
        break

    print("\n  Model provider")
    print("    1) Ollama  - local, no prompt data sent to a cloud model (default)")
    print("    2) Claude  - requires ANTHROPIC_API_KEY; target data is sent to Anthropic")
    print("    3) OpenAI  - requires OPENAI_API_KEY; target data is sent to OpenAI")
    providers = {
        "1": ("ollama", "qwen35-9b-256k:latest"),
        "2": ("claude", "claude-opus-5"),
        "3": ("openai", "gpt-4o"),
    }
    while True:
        choice = input("  Choose 1-3 [1]: ").strip() or "1"
        if choice in providers:
            provider, model = providers[choice]
            break
        _message("Try again", "Choose 1, 2, or 3.", style="yellow")

    targets = {
        "scope.yaml": _fill_scope(program, hosts, allow_private),
        "agent.yaml": _fill_agent(start_url, provider, model),
        "profile.json": _fill_profile(start_url),
    }
    print("\nReview")
    print(f"  Program: {program}")
    print(f"  Start:   {start_url}")
    print(f"  Hosts:   {', '.join(hosts)}")
    print(f"  Brain:   {provider} / {model}")
    answer = input(
        "\nConfirm: I have read the program's disclosure policy and obtained authorization "
        "to test these hosts. Write config files? [y/N]: "
    ).strip().lower()
    if answer not in ("y", "yes"):
        _message("Cancelled", "No config files were written.", style="yellow")
        return None
    return targets


def cmd_init(args) -> int:
    interactive = sys.stdin and sys.stdin.isatty() and not args.defaults
    if interactive:
        targets = _interactive_setup()
        if targets is None:
            return 1
    else:
        if not getattr(args, "confirm_authorization", False):
            _message(
                "Authorization required",
                "Non-interactive init requires --confirm-authorization after you have read "
                "the program policy and obtained permission to test the listed hosts.",
                style="red", stderr=True,
            )
            return 2
        targets = {
            "scope.yaml": _SCOPE_TEMPLATE,
            "agent.yaml": _read_example("agent.yaml.example", _AGENT_TEMPLATE),
            "profile.json": _read_example("target_profile.example.json", _PROFILE_TEMPLATE),
        }

    _section("Project files")
    written = []
    for name, content in targets.items():
        if os.path.exists(name) and not args.force:
            _message("Kept", f"{name} already exists (use --force to replace it)", style="yellow")
            continue
        with open(name, "w", encoding="utf-8") as f:
            f.write(content)
        written.append(name)
        _message("Created", name, style="green")

    if not interactive:
        _message("Next", "Edit scope.yaml to match the program policy before any run.", style="yellow")
    elif not written:
        _message("Note", "All three files already existed; nothing was changed.")

    print("\nNext steps")
    print("  1. poch scope --scope scope.yaml   Review what the scope allows")
    print("  2. poch doctor                     Check your local setup")
    print("  3. poch selftest agent             Try the offline loopback run")
    print("  4. poch run                        Start an authorized run (live TUI by default)")
    return 0


def cmd_doctor(args) -> int:
    import importlib.util as u
    import shutil

    _print_banner()
    _section("Required packages")
    failures = 0
    for mod, package in [("requests", "requests"), ("yaml", "pyyaml"),
                         ("lxml", "lxml"), ("httpx", "httpx"),
                         ("rich", "rich")]:
        present = u.find_spec(mod) is not None
        if present:
            _message("OK", f"{package} is installed", style="green")
        else:
            failures += 1
            _message("Missing", f"{package} - install with: python -m pip install {package}",
                     style="red")

    if failures:
        _message("Result", "install the required packages above, then run poch doctor again.", style="red")
        return 1

    from agent.config import Config
    from harness import load_scope

    _section("Optional features")
    for mod, package, note in [
        ("anthropic", "anthropic", "Claude provider"),
        ("openai", "openai", "OpenAI provider"),
        ("playwright", "playwright", "SPA browser handoff"),
    ]:
        if u.find_spec(mod) is not None:
            _message("Available", f"{package} - {note}", style="green")
        else:
            install = f"python -m pip install {package}"
            if mod == "playwright":
                install += " then python -m playwright install chromium"
            _message("Optional", f"{note}; install with: {install}", style="yellow")

    # local brain
    reach = False
    try:
        import requests
        requests.get("http://localhost:11434/api/tags", timeout=1.5)
        reach = True
    except Exception:
        pass
    if reach:
        _message("Ollama", "reachable at http://localhost:11434", style="green")
    else:
        _message("Ollama", "not reachable (needed only when using the Ollama provider)", style="yellow")

    _section("Launcher")
    on_path = shutil.which("poch")
    if on_path:
        _message("OK", f"poch is on PATH: {on_path}", style="green")
    else:
        _message("Not on PATH", "use .\\poch <command> on Windows or python poch.py <command>", style="yellow")

    _section("Project configuration")
    cfg = None
    setup_missing = False
    if os.path.isfile("agent.yaml"):
        try:
            cfg = Config.load("agent.yaml")
            _message("Valid config", f"agent.yaml - {cfg.llm.provider} / {cfg.llm.model}", style="green")
        except Exception as exc:
            failures += 1
            detail, hint = _error_details(exc)
            _message("Invalid config", detail, style="red")
            _message("Fix", hint, style="yellow")
    else:
        setup_missing = True
        _message("Missing", "agent.yaml - create it with poch init", style="yellow")

    scope_path = cfg.scope_path if cfg else "scope.yaml"
    if os.path.isfile(scope_path):
        try:
            scope = load_scope(scope_path)
            _message("Valid scope", f"{scope_path} - {scope.program}: {', '.join(scope.in_scope)}", style="green")
        except Exception as exc:
            failures += 1
            detail, hint = _error_details(exc)
            _message("Invalid scope", detail, style="red")
            _message("Fix", hint, style="yellow")
    else:
        setup_missing = True
        _message("Missing", f"{scope_path} - create it with poch init or fix agent.yaml scope_path", style="yellow")

    profile = {}
    if os.path.isfile("profile.json"):
        try:
            with open("profile.json", "r", encoding="utf-8") as f:
                profile = json.load(f)
            configured_url = profile.get("start_url") if isinstance(profile, dict) else None
            _message("Valid profile", f"profile.json{f' - {configured_url}' if configured_url else ''}", style="green")
        except Exception as exc:
            failures += 1
            detail, hint = _error_details(exc)
            _message("Invalid profile", detail, style="red")
            _message("Fix", hint, style="yellow")
    else:
        profile = {}
        _message("Missing", "profile.json - optional if agent.yaml contains start_url", style="yellow")

    if cfg:
        provider = cfg.llm.provider
        if provider == "ollama" and not reach:
            failures += 1
            _message("Provider needs attention", "agent.yaml selects Ollama, but Ollama is not reachable.", style="red")
            _message("Fix", "Start Ollama, or change llm.provider to claude/openai and configure its API key.", style="yellow")
        elif provider in ("claude", "openai"):
            module = "anthropic" if provider == "claude" else "openai"
            key = cfg.llm.api_key_env or ("ANTHROPIC_API_KEY" if provider == "claude" else "OPENAI_API_KEY")
            if u.find_spec(module) is None:
                failures += 1
                _message("Provider needs attention", f"{provider} is selected but its Python package is missing.", style="red")
                _message("Fix", f"Install with python -m pip install {module}.", style="yellow")
            if not os.environ.get(key):
                failures += 1
                _message("API key missing", f"Set {key} in your environment; do not put it in agent.yaml.", style="red")
            _message("Privacy", "target data is sent to the selected cloud model provider", style="yellow")

        profile_url = profile.get("start_url") if isinstance(profile, dict) else None
        if not cfg.start_url and not profile_url:
            failures += 1
            _message("Start URL missing", "set start_url in agent.yaml or profile.json before running", style="red")

    if failures:
        _message("Result", f"{failures} issue(s) need attention before a run.", style="red")
        return 1
    if setup_missing:
        _message("Result", "setup is incomplete; run poch init, then review scope.yaml.", style="yellow")
        return 0
    _message("Result", "environment checks complete; review any missing optional setup above.", style="green")
    return 0


def cmd_demo(args) -> int:
    """Offline, self-contained end-to-end demo: drive the real agent loop against
    the bundled vulnerable mock with a scripted brain. No live target, API key, or
    model required. Resolves the packaged selftest script whether running from a
    git checkout or an installed wheel (same path as `poch selftest`)."""
    import subprocess
    script = os.path.join(_selftest_dir(), "run_agent_selftest.py")
    cmd = [sys.executable, script]
    if args.tui:
        cmd.append("--tui")
    return subprocess.run(cmd).returncode


def cmd_selftest(args) -> int:
    import subprocess
    suites = {
        "agent": "run_agent_selftest.py",
        "features": "run_features_selftest.py",
        "advanced": "run_advanced_selftest.py",
        "security": "run_security_selftest.py",
        "reliability": "run_reliability_selftest.py",
        "browser": "run_browser_integration.py",
    }
    # `all` runs the offline suites; `browser` needs a real Playwright+Chromium and
    # is run explicitly (or skips gracefully if the browser isn't installed).
    offline = ["agent", "features", "advanced", "security", "reliability"]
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
        _message("Nothing to clean", f"{d} does not exist", style="yellow")
        return 0
    if not args.yes:
        if not sys.stdin or not sys.stdin.isatty():
            _message("Confirmation required", f"refusing to delete {d} without an interactive prompt", style="yellow", stderr=True)
            _message("Hint", "Review the path, then rerun with --yes to confirm deletion.", style="yellow", stderr=True)
            return 2
        ans = input(f"Delete {d!r} (captured traffic, state database, and report)? [y/N]: ").strip().lower()
        if ans not in ("y", "yes"):
            _message("Cancelled", "evidence was not deleted", style="yellow")
            return 1
    shutil.rmtree(d)
    _message("Removed", d, style="green")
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
def _positive_int(value):
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("enter a whole number") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("enter a number greater than zero")
    return parsed


def _port_number(value):
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("enter a port number from 0 to 65535") from exc
    if not 0 <= parsed <= 65535:
        raise argparse.ArgumentTypeError("port must be between 0 and 65535")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="poch", description="poc-harness - scope-aware web testing for explicitly authorized targets.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=("Examples:\n"
                "  poch selftest agent              Try the offline loopback run\n"
                "  poch init                         Create a project config\n"
                "  poch scope                       Review the configured boundary\n"
                "  poch run                         Start an authorized run (live TUI by default)\n"
                "  poch selftest browser            Check Playwright scope handling\n\n"
                "Use only assets covered by your written authorization. Scope config is not permission."))
    p.add_argument("-V", "--version", action="version", version=f"poch {__version__}")
    sub = p.add_subparsers(dest="cmd", metavar="<command>")

    r = sub.add_parser("run", help="run the agent on an authorized target",
                       description="Run using agent.yaml, scope.yaml, and optional profile.json.")
    r.add_argument("--config", help="agent config YAML (default: ./agent.yaml if present)")
    r.add_argument("--scope", help="authorization scope YAML (default: scope.yaml)")
    r.add_argument("--start-url", dest="start_url", help="override the configured starting URL")
    r.add_argument("--goal", help="override the configured goal")
    r.add_argument("--provider", choices=["ollama", "claude", "openai"], help="model provider")
    r.add_argument("--model", help="model name for the selected provider")
    r.add_argument("--base-url", dest="base_url", help="provider endpoint (usually Ollama only)")
    r.add_argument("--evidence-dir", dest="evidence_dir", help="where reports and captured evidence are saved")
    r.add_argument("--max-steps", dest="max_steps", type=_positive_int, help="maximum agent steps")
    r.add_argument("--yes", action="store_true",
                   help="skip all sensitive-action prompts (including state-changing POST checks); use only when you intend full autonomy")
    r.add_argument("--read-only", dest="read_only", action="store_true",
                   help="restrict HTTP to GET/HEAD/OPTIONS and block state-changing/auth/destructive tools")
    r.add_argument("--dry-run", dest="dry_run", action="store_true",
                   help="plan and scope-check actions without executing state-changing or active checks")
    tui = r.add_mutually_exclusive_group()
    tui.add_argument("--tui", dest="tui", action="store_true",
                     help="show the live terminal dashboard (default)")
    tui.add_argument("--no-tui", dest="tui", action="store_false",
                     help="use plain output instead of the live dashboard")
    r.add_argument("--profile", help="target-specific registration/login profile JSON")
    r.set_defaults(func=cmd_run, tui=True)

    rc = sub.add_parser("recon", help="crawl an in-scope target without running checks")
    rc.add_argument("start_url", help="where to begin crawling")
    rc.add_argument("--scope", default="scope.yaml", help="scope YAML (default: scope.yaml)")
    rc.add_argument("--evidence-dir", dest="evidence_dir", default="evidence", help="output folder (default: evidence)")
    rc.add_argument("--state", help="SQLite state database (default: EVIDENCE_DIR/state.db)")
    rc.add_argument("--max-pages", dest="max_pages", type=_positive_int, default=25,
                    help="maximum pages to fetch (default: 25)")
    rc.set_defaults(func=cmd_recon)

    rp = sub.add_parser("report", help="write a Markdown report from saved evidence")
    rp.add_argument("evidence_dir", nargs="?", default="evidence", help="evidence folder (default: evidence)")
    rp.set_defaults(func=cmd_report)

    sc = sub.add_parser("scope", help="review scope rules and check a URL without sending a request")
    sc.add_argument("--scope", default="scope.yaml", help="scope YAML (default: scope.yaml)")
    sc.add_argument("--test", help="URL to check locally against scope rules")
    sc.set_defaults(func=cmd_scope)

    mv = sub.add_parser("mcp-verify", help="verify all configured MCP tool schema SHA-256 pins")
    mv.add_argument("--config", default="agent.yaml", help="agent config (default: agent.yaml)")
    mv.set_defaults(func=cmd_mcp_verify)

    pv = sub.add_parser("plugin-verify", help="show and validate hashes for external check plugins")
    pv.add_argument("--config", default="agent.yaml", help="agent config (default: agent.yaml)")
    pv.set_defaults(func=cmd_plugin_verify)

    st = sub.add_parser("state", help="summarize saved run state and findings")
    st.add_argument("db", nargs="?", default=os.path.join("evidence", "state.db"),
                    help="SQLite file (default: evidence/state.db)")
    st.set_defaults(func=cmd_state)

    oa = sub.add_parser("oast", help="listen for authorized out-of-band test callbacks")
    oa.add_argument("--bind", default="127.0.0.1", help="local interface to listen on (default: 127.0.0.1)")
    oa.add_argument("--port", type=_port_number, default=0, help="local port (default: choose a free port)")
    oa.add_argument("--public-base", dest="public_base", default="",
                    help="public callback URL for authorized remote targets")
    oa.set_defaults(func=cmd_oast)

    ini = sub.add_parser("init", help="walk through setup and create project config files")
    ini.add_argument("--force", action="store_true", help="replace any existing config files")
    ini.add_argument("--defaults", action="store_true", help="non-interactively write starter templates")
    ini.add_argument("--confirm-authorization", action="store_true",
                     help="confirm you read the program policy and obtained authorization (required without prompts)")
    ini.set_defaults(func=cmd_init)

    dm = sub.add_parser("demo", help="run the offline end-to-end demo against the bundled mock (no target/model)",
                        description="Drive the real agent loop against the bundled vulnerable mock with a scripted "
                                    "brain. Fully offline: no live target, API key, or model needed.")
    dmg = dm.add_mutually_exclusive_group()
    dmg.add_argument("--tui", dest="tui", action="store_true",
                     help="show the live terminal dashboard (default)")
    dmg.add_argument("--no-tui", dest="tui", action="store_false",
                     help="use plain output instead of the live dashboard")
    dm.set_defaults(func=cmd_demo, tui=True)

    dr = sub.add_parser("doctor", help="check environment + setup and suggest fixes")
    dr.set_defaults(func=cmd_doctor)

    cl = sub.add_parser("clean", help="delete saved traffic, state, and reports")
    cl.add_argument("evidence_dir", nargs="?", default="evidence", help="folder to remove (default: evidence)")
    cl.add_argument("--yes", action="store_true", help="confirm deletion without prompting")
    cl.set_defaults(func=cmd_clean)

    sel = sub.add_parser("selftest", help="run offline checks or the optional Playwright browser test")
    sel.add_argument("suite", nargs="?", default="all",
                     choices=["all", "agent", "features", "advanced", "security", "reliability", "browser"],
                     help="suite: all (offline), agent, features, advanced, security, reliability, or browser")
    sel.set_defaults(func=cmd_selftest)

    v = sub.add_parser("version", help="show version + environment")
    v.set_defaults(func=cmd_version)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        _print_banner()
        _section("Getting started")
        print("  poch selftest agent  Try an offline loopback run; no target or model needed")
        print("  poch doctor     Check dependencies and project config")
        print("  poch init       Set up this program's scope and config")
        print("  poch run        Run after reviewing the scope (live TUI by default)")
        print("\nOn Windows without PATH setup, use .\\poch <command> or python poch.py <command>.\n")
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except KeyboardInterrupt:
        _message("Interrupted", "stopped by user", style="yellow", stderr=True)
        return 130
    except Exception as exc:
        if os.environ.get("POCH_DEBUG") == "1":
            raise
        detail, hint = _error_details(exc)
        _message("Error", detail, style="red", stderr=True)
        if hint:
            _message("Hint", hint, style="yellow", stderr=True)
        return 1


# --------------------------------------------------------------------------- #
# init templates
# --------------------------------------------------------------------------- #
def _read_example(name, fallback):
    path = os.path.join(ROOT, name)
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    return fallback


def _fill_scope(program, hosts, allow_private=False):
    host_yaml = "\n".join(f"  - {json.dumps(h, ensure_ascii=False)}" for h in hosts)
    program_yaml = json.dumps(program, ensure_ascii=False)
    return (f'# Technical scope boundary only; it does not grant legal authorization.\n'
            f'# Read the target program policy and independently obtain permission before testing.\n'
            f'# Generated by `poch init`; verify every entry before running.\n'
            f'program: {program_yaml}\npolicy_url: ""\n'
            f'authorization: >\n  Testing limited to the in-scope hosts below, '
            f"within the program's rules.\n\n"
            f"in_scope_hosts:\n{host_yaml}\n\nout_of_scope_hosts: []\n\n"
            f"rules:\n  max_requests_per_second: 2\n  destructive_allowed: false\n"
            f"  allow_private_addresses: {str(bool(allow_private)).lower()}\n\n"
            f'test_accounts:\n  - id: "A"\n    note: "attacker account you own"\n'
            f'  - id: "B"\n    note: "victim account you own"\n')


def _fill_agent(start_url, provider, model):
    return (f'goal: "Map the attack surface and safely test for access-control (IDOR) issues."\n'
            f'start_url: {json.dumps(start_url, ensure_ascii=False)}\nscope_path: "scope.yaml"\n'
            f'evidence_dir: "evidence"\nstate_path: "evidence/state.db"\n'
            f'llm:\n  provider: {json.dumps(provider)}\n  model: {json.dumps(model)}\n'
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


_SCOPE_TEMPLATE = """# Technical scope boundary only; it does not grant legal authorization.
# Read the target program policy and independently obtain permission before testing.
# Fill this from the program's policy page and verify every entry before running.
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
  allow_private_addresses: false  # only enable for self-owned/private test targets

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
