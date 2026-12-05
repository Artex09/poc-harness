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

Plugins are trusted local Python code and are imported into the agent process;
this interface is not a sandbox. Tool names must be unique. Modules without a
`TOOL_PLUGIN` export remain ordinary helper/check modules and are ignored by
tool registration. No change to `agent/tools.py` or `agent/orchestrator.py` is
needed when adding a conforming module.

Network checks should only use `GuardedSession` so scope enforcement, request
budgets, retries, and evidence capture remain active. Checks that can alter
target state should require human approval by default and should only use
caller-supplied test-account data.
