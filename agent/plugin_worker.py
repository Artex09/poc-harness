"""Isolated subprocess runner for external (non-builtin) TOOL_PLUGIN modules.

Note: Subprocess isolation + environment scrubbing prevents external plugins
from reading parent-process secrets (e.g. LLM API keys) or mutating orchestrator
memory/SQLite directly, and routes ctx.accounts HTTP traffic back through the
parent's ScopeGuard/GuardedSession. Full OS/container sandboxing (Docker,
bubblewrap, AppContainer) is still required for untrusted native code.
"""
from __future__ import annotations

import hmac
import importlib.util
import inspect
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

from harness import ScopeViolation, scrub_secrets

_SAFE_ENV_KEYS = {
    "PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP",
    "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "LANG", "LC_ALL",
    "PYTHONPATH", "VIRTUAL_ENV", "CONDA_PREFIX", "SSL_CERT_FILE", "SSL_CERT_DIR",
}


def _scrubbed_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() in _SAFE_ENV_KEYS}
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{root}{os.pathsep}{existing_pp}" if existing_pp else root
    if extra:
        env.update(extra)
    return env


def inspect_plugin_subprocess(module_path: str, timeout: int = 15) -> dict:
    """Read TOOL_PLUGIN metadata in a scrubbed subprocess without importing into parent."""
    proc = subprocess.run(
        [sys.executable, "-m", "agent.plugin_worker", "inspect", module_path],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=_scrubbed_env(),
    )
    if proc.returncode != 0:
        err = scrub_secrets((proc.stderr or proc.stdout or "plugin inspect failed").strip())[:400]
        raise RuntimeError(err)
    return json.loads(proc.stdout)


def run_plugin_subprocess(module_path: str, ctx, args: dict, timeout: int = 90) -> dict:
    """Execute a pinned external TOOL_PLUGIN handler in an isolated subprocess."""
    token = secrets.token_hex(24)
    lock = threading.Lock()

    class _RpcHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            auth = self.headers.get("X-Plugin-Token", "")
            if not hmac.compare_digest(auth, token):
                self._reply(403, {"ok": False, "error": "unauthorized"})
                return
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(min(length, 2_000_000))
            try:
                req = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                self._reply(400, {"ok": False, "error": str(exc)})
                return

            with lock:
                try:
                    if self.path == "/http":
                        label = str(req.get("session_label") or "anon")
                        ident = ctx.accounts.get(label) or ctx.accounts.anonymous(label)
                        method = str(req.get("method", "GET")).upper()
                        url = str(req.get("url", ""))
                        kw = req.get("kwargs") or {}
                        if not isinstance(kw, dict):
                            kw = {}
                        kw.pop("allow_redirects", None)
                        kw.pop("proxies", None)
                        resp = ident.session.request(method, url, **kw)
                        self._reply(200, {
                            "ok": True,
                            "status_code": resp.status_code,
                            "headers": dict(resp.headers),
                            "text": resp.text,
                            "url": resp.url,
                        })
                    elif self.path == "/finding":
                        ctx.state.add_finding(
                            str(req.get("check_name", "plugin")),
                            str(req.get("url", "")),
                            bool(req.get("confirmed")),
                            severity=str(req.get("severity", "")),
                            detail=req.get("detail"),
                        )
                        self._reply(200, {"ok": True})
                    elif self.path == "/note":
                        ctx.state.note(str(req.get("key", "plugin")), req.get("value"))
                        self._reply(200, {"ok": True})
                    else:
                        self._reply(404, {"ok": False, "error": "unknown rpc endpoint"})
                except ScopeViolation as exc:
                    self._reply(200, {"ok": False, "scope_violation": True, "error": str(exc)})
                except Exception as exc:
                    self._reply(200, {"ok": False, "error": scrub_secrets(str(exc))[:400]})

        def _reply(self, status: int, payload: dict):
            data = json.dumps(payload, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _RpcHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    workdir = tempfile.mkdtemp(prefix="poc-plugin-work-")
    try:
        payload = {
            "args": args,
            "identities": list(ctx.accounts.identities.keys()) if getattr(ctx, "accounts", None) else [],
            "program": getattr(getattr(ctx, "guard", None), "program", ""),
            "in_scope": list(getattr(getattr(ctx, "guard", None), "in_scope", []) or []),
            "evidence_dir": workdir,
        }
        proc = subprocess.run(
            [sys.executable, "-m", "agent.plugin_worker", "run", module_path],
            input=json.dumps(payload, default=str),
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=workdir,
            env=_scrubbed_env({
                "POC_PLUGIN_RPC_URL": f"http://127.0.0.1:{port}",
                "POC_PLUGIN_RPC_TOKEN": token,
            }),
        )
        if proc.returncode != 0:
            err = scrub_secrets((proc.stderr or proc.stdout or "plugin worker failed").strip())[:400]
            return {"ok": False, "error": err}
        out = json.loads(proc.stdout)
        return out if isinstance(out, dict) else {"ok": True, "result": out}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"plugin timed out after {timeout}s"}
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(workdir, ignore_errors=True)


# --------------------------------------------------------------------------- #
# Subprocess entry point
# --------------------------------------------------------------------------- #
def _load_module(module_path: str):
    spec = importlib.util.spec_from_file_location("poc_external_plugin", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load plugin module: {module_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rpc_call(endpoint: str, payload: dict) -> dict:
    base = os.environ["POC_PLUGIN_RPC_URL"].rstrip("/")
    token = os.environ["POC_PLUGIN_RPC_TOKEN"]
    req = Request(
        f"{base}{endpoint}",
        data=json.dumps(payload, default=str).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Plugin-Token": token},
        method="POST",
    )
    with urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


class _ProxyResponse:
    def __init__(self, data: dict):
        self.status_code = int(data.get("status_code", 0))
        self.headers = dict(data.get("headers") or {})
        self.text = str(data.get("text") or "")
        self.content = self.text.encode("utf-8", "replace")
        self.url = str(data.get("url") or "")

    def json(self):
        return json.loads(self.text)


class _ProxySession:
    def __init__(self, label: str):
        self.label = label

    def request(self, method: str, url: str, **kwargs) -> _ProxyResponse:
        res = _rpc_call("/http", {
            "session_label": self.label,
            "method": method,
            "url": url,
            "kwargs": kwargs,
        })
        if not res.get("ok"):
            if res.get("scope_violation"):
                raise ScopeViolation(res.get("error", "blocked by scope"))
            raise RuntimeError(res.get("error", "plugin HTTP call failed"))
        return _ProxyResponse(res)

    def get(self, url: str, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs):
        return self.request("POST", url, **kwargs)

    def head(self, url: str, **kwargs):
        return self.request("HEAD", url, **kwargs)


class _ProxyIdentity:
    def __init__(self, label: str):
        self.label = label
        self.session = _ProxySession(label)


class _ProxyAccounts:
    def __init__(self, labels: list[str]):
        self.identities = {lbl: _ProxyIdentity(lbl) for lbl in labels}

    def get(self, label: str):
        return self.identities.get(label)

    def anonymous(self, label: str = "anon"):
        ident = _ProxyIdentity(label)
        self.identities[label] = ident
        return ident


class _ProxyState:
    def add_finding(self, check_name: str, url: str, confirmed: bool, severity: str = "", detail=None):
        _rpc_call("/finding", {
            "check_name": check_name,
            "url": url,
            "confirmed": confirmed,
            "severity": severity,
            "detail": detail,
        })

    def note(self, key: str, value):
        _rpc_call("/note", {"key": key, "value": value})


class _ProxyGuard:
    def __init__(self, program: str, in_scope: list[str]):
        self.program = program
        self.in_scope = in_scope


class _ProxyContext:
    def __init__(self, init_payload: dict):
        self.accounts = _ProxyAccounts(init_payload.get("identities") or [])
        self.state = _ProxyState()
        self.guard = _ProxyGuard(init_payload.get("program", ""), init_payload.get("in_scope") or [])
        self.evidence_dir = init_payload.get("evidence_dir") or tempfile.gettempdir()
        self.target_profile = {}
        self.config = None


def _main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: plugin_worker.py <inspect|run> <module_path>", file=sys.stderr)
        return 2
    mode, module_path = argv[0], argv[1]
    mod = _load_module(module_path)
    plugin = getattr(mod, "TOOL_PLUGIN", None)
    if mode == "inspect":
        if plugin is None:
            print(json.dumps({"has_plugin": False}))
            return 0
        handler = plugin.get("handler")
        req_args = []
        if callable(handler):
            try:
                params = list(inspect.signature(handler).parameters.values())[1:]
                req_args = [
                    p.name for p in params
                    if p.default is inspect.Parameter.empty
                    and p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
                ]
            except (TypeError, ValueError):
                req_args = []
        print(json.dumps({
            "has_plugin": True,
            "name": plugin.get("name"),
            "description": plugin.get("description"),
            "args": plugin.get("args"),
            "required_args": req_args,
            "risk_level": plugin.get("risk_level", "state_changing"),
            "prerequisites": plugin.get("prerequisites", []),
        }))
        return 0
    if mode == "run":
        if not isinstance(plugin, dict) or not callable(plugin.get("handler")):
            raise RuntimeError("missing TOOL_PLUGIN handler")
        payload = json.loads(sys.stdin.read() or "{}")
        ctx = _ProxyContext(payload)
        result = plugin["handler"](ctx, **(payload.get("args") or {}))
        print(json.dumps(result, default=str))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
