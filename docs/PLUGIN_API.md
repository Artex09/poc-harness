# Check plugin API

`agent.tools.build_toolbox()` discovers Python modules directly under `checks/`.
A module becomes an agent tool when it exports a `TOOL_PLUGIN` mapping:

```python
TOOL_PLUGIN = {
    "name": "check_example",
    "description": "Short description shown to the agent.",
    "args": {"url": "in-scope URL to inspect"},
    "handler": run_tool,
}

def run_tool(ctx, url: str) -> dict:
    # Use ctx.guard, ctx.evidence_dir, ctx.accounts and ctx.state.
    # All HTTP traffic must go through an identity's GuardedSession.
    return {"ok": True, "confirmed": False, "url": url}
```

`handler` receives the shared `Context` first and then the model-supplied named
arguments. It should return a small JSON-compatible dictionary. A plugin may
also export a lower-level `run(guard, evidence_dir, target, session)` function
and keep its handler as a thin adapter, as the built-in CSRF, JWT, and SQLi
checks do.

The built-in checks are trusted project code. An added module under `checks/`
is not imported until its SHA-256 matches `plugins.sha256` in `agent.yaml`.
Run `poch plugin-verify` to see each candidate module hash without importing it,
review the source, then pin that hash. `plugin-verify` returns nonzero while a
candidate is unpinned or differs from the configured hash.

**A hash pin is an integrity check, not a sandbox.** Once allowed, plugin Python
code still runs in the agent process with its environment, filesystem, network,
and memory privileges. Do not treat a separate Python subprocess alone as a
security boundary; real isolation requires OS/container restrictions and a
deliberately smaller RPC interface. Use reviewed plugins only, or expose external
tools through the separately pinned MCP bridge.

Tool names must be unique. Modules without a
`TOOL_PLUGIN` export remain ordinary helper/check modules and are ignored by
tool registration. No change to `agent/tools.py` or `agent/orchestrator.py` is
needed when adding a conforming module.

Network checks should only use `GuardedSession` so scope enforcement, request
budgets, retries, and evidence capture remain active. Checks that can alter
target state should require human approval by default and should only use
caller-supplied test-account data.
