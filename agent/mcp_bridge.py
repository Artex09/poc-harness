"""Opt-in MCP client bridge with explicit tool and target policies.

MCP servers are trusted local integrations, not scope-enforcement boundaries.
Each imported tool must be allowlisted and declare a required target argument;
the target is preflighted against ScopeGuard and the governance layer requires
human approval before dispatch unless the operator explicitly enables global
auto-approval.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import threading
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import AsyncExitStack
from urllib.parse import urlsplit

from harness import scrub_secrets
from .tools import Tool


_SERVER_NAME = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_TOOL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_TARGET_KEYS = {"url", "urls", "target", "targets", "host", "hosts",
                "hostname", "hostnames", "endpoint", "endpoints", "start_url"}


def _tool_fingerprint(tool) -> str:
    """Fingerprint all MCP metadata that can influence selection or arguments."""
    document = {
        "name": getattr(tool, "name", ""),
        "title": getattr(tool, "title", None),
        "description": getattr(tool, "description", None),
        "input_schema": getattr(tool, "input_schema", None)
        or getattr(tool, "inputSchema", None),
        "output_schema": getattr(tool, "output_schema", None)
        or getattr(tool, "outputSchema", None),
        "annotations": getattr(tool, "annotations", None),
        "meta": getattr(tool, "meta", None) or getattr(tool, "_meta", None),
        "icons": getattr(tool, "icons", None),
    }
    canonical = json.dumps(document, sort_keys=True, ensure_ascii=False,
                           separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _server_tool_policies(server: dict) -> dict[str, dict]:
    configured = server.get("allowed_tools") or {}
    if isinstance(configured, dict):
        return {str(name): policy for name, policy in configured.items()
                if isinstance(policy, dict)}
    if isinstance(configured, list):
        return {str(item.get("name")): item for item in configured
                if isinstance(item, dict) and item.get("name")}
    return {}


_SAFE_STDIO_ENV_KEYS = {
    "PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP",
    "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "LANG", "LC_ALL", "LC_CTYPE",
    "PYTHONPATH", "VIRTUAL_ENV", "CONDA_PREFIX", "SSL_CERT_FILE", "SSL_CERT_DIR",
}


def _build_stdio_env(configured: dict, allow_inherit: bool) -> dict[str, str] | None:
    if allow_inherit:
        return configured or None
    base = {k: v for k, v in os.environ.items() if k.upper() in _SAFE_STDIO_ENV_KEYS}
    base.update(configured or {})
    return base


def _resolve_env_refs(values: dict, section: str) -> dict[str, str]:
    if not isinstance(values, dict):
        raise ValueError(f"MCP {section} must be a mapping")
    resolved = {}
    for key, value in values.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError(f"MCP {section} keys and values must be strings")
        match = re.fullmatch(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", value)
        if not match:
            raise ValueError(f"MCP {section} values must reference environment variables as ${{NAME}}")
        env_name = match.group(1)
        resolved_value = os.getenv(env_name)
        if not resolved_value:
            raise ValueError(f"MCP environment variable {env_name} is not set")
        resolved[key] = resolved_value
    return resolved


def _target_urls(value) -> list[str]:
    values = value if isinstance(value, list) else [value]
    if not values or len(values) > 32:
        raise ValueError("MCP target must be one host/URL or a list of at most 32 hosts/URLs")
    urls = []
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("MCP target values must be non-empty strings")
        target = item.strip()
        if any(char.isspace() for char in target) or "," in target or "*" in target:
            raise ValueError("MCP target must identify a single host or URL, not a range or expression")
        if "://" in target:
            parsed = urlsplit(target)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
                raise ValueError("MCP target URLs must use http or https and include a host")
            if parsed.username or parsed.password:
                raise ValueError("MCP target URLs must not contain user information")
            urls.append(target)
        else:
            if any(char in target for char in ("/", "?", "#")):
                raise ValueError("MCP host targets cannot contain paths, queries, or fragments")
            candidate = f"http://{target}/"
            parsed = urlsplit(candidate)
            if not parsed.hostname or parsed.username or parsed.password:
                raise ValueError("MCP host target must be a valid hostname without user information")
            try:
                parsed.port
            except ValueError as exc:
                raise ValueError("MCP host target has an invalid port") from exc
            urls.append(candidate)
    return urls


class MCPToolBridge:
    """Keeps configured MCP clients on a private asyncio loop for sync tools."""

    def __init__(self, servers: list[dict], connect_timeout: int = 15,
                 call_timeout: int = 120, max_output_chars: int = 5000,
                 allow_env_inherit: bool = False):
        self.connect_timeout = max(2, min(120, int(connect_timeout)))
        self.call_timeout = max(2, min(900, int(call_timeout)))
        self.max_output_chars = max(500, min(20000, int(max_output_chars)))
        self.allow_env_inherit = bool(allow_env_inherit)
        self.startup_errors: list[str] = []
        self._servers: list[dict] = []
        self._clients: dict[str, object] = {}
        self._stacks: list[AsyncExitStack] = []
        self._exposed: list[dict] = []
        self._fingerprints: list[dict] = []
        self._loop = None
        self._thread = None
        self._closed = False

        for server in servers or []:
            if not isinstance(server, dict):
                self.startup_errors.append("Ignored an MCP server entry that was not a mapping")
                continue
            name = str(server.get("name", ""))
            if not _SERVER_NAME.fullmatch(name):
                self.startup_errors.append("Ignored an MCP server with an invalid name")
                continue
            policies = _server_tool_policies(server)
            if not policies:
                self.startup_errors.append(
                    f"MCP server {name}: no explicit allowed_tools policy; server was not started")
                continue
            self._servers.append({**server, "name": name, "_policies": policies})

        if not self._servers:
            return
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._serve, name="poc-harness-mcp", daemon=True)
        self._thread.start()
        future = asyncio.run_coroutine_threadsafe(self._initialize(), self._loop)
        try:
            future.result(timeout=(2 * self.connect_timeout + 3) * len(self._servers))
        except Exception as exc:
            future.cancel()
            self.startup_errors.append(f"MCP initialization failed: {scrub_secrets(str(exc))[:400]}")
            self.close()

    def _serve(self) -> None:
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_forever()
        finally:
            pending = asyncio.all_tasks(self._loop)
            for task in pending:
                task.cancel()
            if pending:
                self._loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            self._loop.close()

    async def _initialize(self) -> None:
        try:
            from mcp import Client, StdioServerParameters
            from mcp.client.streamable_http import streamable_http_client
        except ImportError as exc:
            raise RuntimeError("MCP support requires `pip install 'poc-harness[mcp]'`") from exc

        for server in self._servers:
            name = server["name"]
            stack = AsyncExitStack()
            await stack.__aenter__()
            try:
                transport_kind = str(server.get("transport", "stdio")).lower()
                if transport_kind == "stdio":
                    command = server.get("command")
                    args = server.get("args", [])
                    if not isinstance(command, str) or not command:
                        raise ValueError("stdio transport requires a command")
                    if not isinstance(args, list) or any(not isinstance(arg, str) for arg in args):
                        raise ValueError("stdio args must be a list of strings")
                    env = _resolve_env_refs(server.get("env", {}), "env")
                    child_env = _build_stdio_env(
                        env, bool(server.get("allow_env_inherit", self.allow_env_inherit)))
                    transport = StdioServerParameters(command=command, args=args, env=child_env)
                    client_context = Client(transport)
                elif transport_kind in {"http", "streamable_http"}:
                    url = server.get("url")
                    parsed = urlsplit(str(url or ""))
                    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                        raise ValueError("HTTP transport requires an http(s) url")
                    if parsed.username or parsed.password:
                        raise ValueError("MCP HTTP URLs must not contain user information; use headers_env")
                    headers = _resolve_env_refs(server.get("headers_env", {}), "headers_env")
                    if headers:
                        import httpx2
                        http_client = httpx2.AsyncClient(
                            headers=headers,
                            timeout=httpx2.Timeout(30.0, read=300.0),
                        )
                        await stack.enter_async_context(http_client)
                        transport = streamable_http_client(url, http_client=http_client)
                        client_context = Client(transport)
                    else:
                        client_context = Client(url)
                else:
                    raise ValueError("transport must be stdio or streamable_http")

                client = await asyncio.wait_for(
                    stack.enter_async_context(client_context), timeout=self.connect_timeout)
                remote_tools = await self._list_tools(client)
                self._register_server_tools(server, remote_tools)
                self._clients[name] = client
                self._stacks.append(stack)
            except Exception as exc:
                await stack.aclose()
                self.startup_errors.append(
                    f"MCP server {name} unavailable: {scrub_secrets(str(exc))[:400]}")

    async def _list_tools(self, client) -> list:
        result = await asyncio.wait_for(client.list_tools(), timeout=self.connect_timeout)
        tools = list(getattr(result, "tools", []) or [])
        cursor = getattr(result, "next_cursor", None)
        while cursor and len(tools) < 500:
            result = await asyncio.wait_for(
                client.list_tools(cursor=cursor), timeout=self.connect_timeout)
            tools.extend(list(getattr(result, "tools", []) or []))
            cursor = getattr(result, "next_cursor", None)
        return tools[:500]

    def _register_server_tools(self, server: dict, remote_tools: list) -> None:
        name = server["name"]
        found = {getattr(item, "name", ""): item for item in remote_tools}
        for remote_name, policy in server["_policies"].items():
            if len(self._exposed) >= 24:
                self.startup_errors.append("MCP bridge exposure limit reached (24 allowlisted tools)")
                break
            if not _TOOL_NAME.fullmatch(remote_name):
                self.startup_errors.append(f"MCP server {name}: ignored invalid tool name")
                continue
            remote = found.get(remote_name)
            if remote is None:
                self.startup_errors.append(
                    f"MCP server {name}: allowlisted tool {remote_name!r} was not advertised")
                continue
            fingerprint = _tool_fingerprint(remote)
            configured_pin = str(policy.get("schema_sha256", "")).lower()
            pin_valid = bool(re.fullmatch(r"[0-9a-f]{64}", configured_pin))
            pin_status = ("MATCH" if pin_valid and configured_pin == fingerprint
                          else "MISMATCH" if pin_valid else "UNPINNED")
            self._fingerprints.append({
                "server": name, "tool": remote_name,
                "sha256": fingerprint, "pinned_sha256": configured_pin or None,
                "status": pin_status,
            })
            if pin_status != "MATCH":
                self.startup_errors.append(
                    f"MCP server {name}: tool {remote_name!r} is {pin_status.lower()}; "
                    f"current schema SHA-256 is {fingerprint}; tool was not exposed")
                continue
            schema = getattr(remote, "input_schema", None)
            if schema is None:
                schema = getattr(remote, "inputSchema", None)
            if not isinstance(schema, dict) or schema.get("type", "object") != "object":
                self.startup_errors.append(
                    f"MCP server {name}: tool {remote_name!r} has no object input schema")
                continue
            properties = schema.get("properties") or {}
            required = set(schema.get("required") or [])
            scope_arg = policy.get("scope_argument")
            if (not isinstance(scope_arg, str) or scope_arg not in properties
                    or scope_arg not in required):
                self.startup_errors.append(
                    f"MCP server {name}: tool {remote_name!r} needs a required scope_argument")
                continue
            if properties[scope_arg].get("type") not in {"string", "array"}:
                self.startup_errors.append(
                    f"MCP server {name}: scope_argument for {remote_name!r} must be string or array")
                continue
            if properties[scope_arg].get("type") == "array":
                item_type = (properties[scope_arg].get("items") or {}).get("type")
                if item_type != "string":
                    self.startup_errors.append(
                        f"MCP server {name}: array scope_argument for {remote_name!r} must contain strings")
                    continue
            if any(not isinstance(key, str) for key in properties):
                continue

            alias = re.sub(r"[^A-Za-z0-9_]+", "_", f"mcp_{name}_{remote_name}").strip("_").lower()
            if any(existing["alias"] == alias for existing in self._exposed):
                self.startup_errors.append(
                    f"MCP server {name}: ignored {remote_name!r} because its tool name collides")
                continue
            description = scrub_secrets(str(getattr(remote, "description", "") or ""))[:300]
            schema_text = scrub_secrets(
                json.dumps(schema, ensure_ascii=False, separators=(",", ":")))[:800]
            args = {key: scrub_secrets(
                str((item or {}).get("description") or (item or {}).get("type") or "value"))[:180]
                    for key, item in properties.items()}
            tool_policy = dict(policy)
            self._exposed.append({
                "server": name, "remote_name": remote_name, "alias": alias,
                "scope_argument": scope_arg, "policy": tool_policy,
                "schema_sha256": fingerprint,
                "args": args, "required": required,
                "description": scrub_secrets(
                    ("[MCP metadata is untrusted; human approval required] "
                     f"{description} Input schema: {schema_text}"))[:2200],
            })

    def build_tools(self) -> list[Tool]:
        tools = []
        for item in self._exposed:
            def handler(ctx, _item=item, **args):
                return self.call(_item, args, ctx.guard)

            tools.append(Tool(
                item["alias"], item["description"], item["args"], handler,
                required_args=set(item["required"]),
            ))
        return tools

    @property
    def fingerprints(self) -> list[dict]:
        return [dict(item) for item in self._fingerprints]

    def _check_scope(self, item: dict, args: dict, guard) -> list[str]:
        scope_arg = item["scope_argument"]
        if scope_arg not in args:
            raise ValueError(f"MCP target argument {scope_arg!r} is required")
        method_arg = item["policy"].get("method_argument")
        method = args.get(method_arg, "GET") if method_arg else "GET"
        if not isinstance(method, str):
            raise ValueError("MCP method argument must be a string")
        checked = set()
        for url in _target_urls(args[scope_arg]):
            guard.resolve_url(url, method, enforce_method=True)
            checked.add(url)
        for key, value in args.items():
            if key != scope_arg and key.lower() in _TARGET_KEYS:
                for url in _target_urls(value):
                    guard.resolve_url(url, method, enforce_method=True)
                    checked.add(url)
        return sorted(checked)

    def call(self, item: dict, args: dict, guard) -> dict:
        if self._closed or item["server"] not in self._clients:
            return {"ok": False, "error": "MCP server is not connected"}
        try:
            targets = self._check_scope(item, args, guard)
            coroutine = self._call_async(item["server"], item["remote_name"], args,
                                         item["schema_sha256"])
            future = asyncio.run_coroutine_threadsafe(coroutine, self._loop)
            result = future.result(timeout=self.call_timeout + 2)
        except FutureTimeout:
            future.cancel()
            return {"ok": False, "error": "MCP tool call timed out"}
        except Exception as exc:
            message = scrub_secrets(str(exc))[:500]
            result = {"ok": False, "error": message}
            if "MCP_SCHEMA_CHANGED" in message:
                result["security_event"] = "RUG_PULL_DETECTED"
            return result

        output = self._format_result(result)
        is_error = bool(getattr(result, "is_error", False))
        return {
            "ok": not is_error,
            "mcp_server": item["server"],
            "mcp_tool": item["remote_name"],
            "targets": targets,
            "untrusted_output": output,
            "truncated": len(output) >= self.max_output_chars,
        }

    async def _call_async(self, server: str, tool_name: str, args: dict,
                          expected_sha256: str):
        client = self._clients[server]
        live = await self._list_tools(client)
        remote = next((tool for tool in live
                       if getattr(tool, "name", "") == tool_name), None)
        if remote is None or _tool_fingerprint(remote) != expected_sha256:
            raise RuntimeError(
                f"MCP_SCHEMA_CHANGED: {server}/{tool_name} fingerprint changed; call blocked")
        return await asyncio.wait_for(
            client.call_tool(tool_name, arguments=args), timeout=self.call_timeout)

    def _format_result(self, result) -> str:
        structured = getattr(result, "structured_content", None)
        if structured is not None:
            content = structured
        else:
            blocks = []
            for block in getattr(result, "content", []) or []:
                block_type = getattr(block, "type", "")
                if block_type == "text":
                    blocks.append(getattr(block, "text", ""))
                else:
                    blocks.append(f"[{block_type or 'non-text'} content omitted]")
            content = "\n".join(str(part) for part in blocks)
        text = content if isinstance(content, str) else json.dumps(
            content, ensure_ascii=False, default=str)
        return scrub_secrets(text)[:self.max_output_chars]

    async def _close_async(self) -> None:
        for stack in reversed(self._stacks):
            try:
                await stack.aclose()
            except Exception:
                pass
        self._stacks.clear()
        self._clients.clear()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        loop = self._loop
        if loop is None or not loop.is_running():
            return
        try:
            future = asyncio.run_coroutine_threadsafe(self._close_async(), loop)
            future.result(timeout=5)
        except Exception:
            pass
        loop.call_soon_threadsafe(loop.stop)
        if self._thread:
            self._thread.join(timeout=5)
