"""
Chain execution — the dynamic phase of graph-based planning.

Runs a PlanGraph in dependency order. Each step's result is captured into a
Blackboard; later steps reference those values via ${var} placeholders, so the
output of one step becomes the input of the next (leak -> reuse -> escalate).
"""
from __future__ import annotations

import re

VAR_RE = re.compile(r"\$\{([^}]+)\}")


def dig(obj, path: str):
    """Walk a dotted path into nested dicts/lists: 'json.user.token' or 'list.0.id'."""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


class Blackboard:
    def __init__(self, initial: dict | None = None):
        self.vars = dict(initial or {})

    def set(self, name, value):
        self.vars[name] = value

    def resolve(self, obj):
        """Recursively replace ${var} in strings. A string that is exactly '${x}'
        returns the raw (possibly non-string) value; otherwise it's substituted in."""
        if isinstance(obj, str):
            m = VAR_RE.fullmatch(obj.strip())
            if m:
                return dig_vars(self.vars, m.group(1))
            return VAR_RE.sub(lambda mm: str(dig_vars(self.vars, mm.group(1)) or ""), obj)
        if isinstance(obj, dict):
            return {k: self.resolve(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.resolve(v) for v in obj]
        return obj


def dig_vars(vars: dict, name: str):
    if name in vars:
        return vars[name]
    return dig(vars, name)       # supports ${token} and ${result.json.id}


def run_chain(graph, toolbox, ctx, blackboard: Blackboard | None = None,
              on_event=None) -> dict:
    """
    Execute every node in topological order. Returns a summary:
      {steps:[...], vars:{...}, ok:bool}
    A node fails soft: its error is recorded and the chain continues (later nodes
    that needed its output will see empty values — visible in the summary).
    """
    bb = blackboard or Blackboard()
    steps = []
    for node in graph.topo_order():
        if node.tool not in toolbox:
            steps.append({"id": node.id, "ok": False, "error": f"unknown tool {node.tool}"})
            continue
        args = bb.resolve(node.args)
        if on_event:
            on_event({"kind": "chain_step", "id": node.id, "tool": node.tool, "args": args})
        try:
            result = toolbox[node.tool].handler(ctx, **args)
        except Exception as e:
            steps.append({"id": node.id, "tool": node.tool, "ok": False, "error": str(e)})
            continue
        captured = {}
        for var, path in (node.capture or {}).items():
            val = dig(result, path)
            bb.set(var, val)
            captured[var] = val
        steps.append({"id": node.id, "tool": node.tool, "ok": bool(result.get("ok", True)),
                      "captured": captured, "result_status": result.get("status"),
                      "confirmed": result.get("confirmed")})
    return {"ok": True, "steps": steps, "vars": bb.vars}
