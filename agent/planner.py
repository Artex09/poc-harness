"""
Graph-based planning — turn a goal into an interconnected chain of steps.

A single IDOR check is one move. Real impact is a CHAIN: leak a token -> use it
to reach an admin area -> act with those privileges. This module models that as a
dependency graph of steps; agent/chain.py executes it, passing each step's output
forward through a shared blackboard.

PlanNode:
  id          unique name
  description what this step is for
  tool        which registered tool to run
  args        tool args; may contain ${var} placeholders filled from earlier steps
  capture     {var_name: "dotted.path.into.result"} -> store outputs for later steps
  depends_on  ids that must run first

A PlanGraph validates ids/deps and yields a safe topological order (cycle-detected).
build_plan() can ask an LLM to emit such a graph; tests build one by hand.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .llm import extract_json


@dataclass
class PlanNode:
    id: str
    tool: str
    description: str = ""
    args: dict = field(default_factory=dict)
    capture: dict = field(default_factory=dict)
    depends_on: list = field(default_factory=list)


class PlanGraph:
    def __init__(self, nodes: list[PlanNode]):
        self.nodes = {n.id: n for n in nodes}
        if len(self.nodes) != len(nodes):
            raise ValueError("duplicate node ids in plan")
        for n in nodes:
            for d in n.depends_on:
                if d not in self.nodes:
                    raise ValueError(f"node {n.id!r} depends on unknown node {d!r}")

    def topo_order(self) -> list[PlanNode]:
        """Kahn's algorithm; raises on a cycle."""
        indeg = {i: len(n.depends_on) for i, n in self.nodes.items()}
        ready = [i for i, d in indeg.items() if d == 0]
        order = []
        while ready:
            i = ready.pop(0)
            order.append(self.nodes[i])
            for j, n in self.nodes.items():
                if i in n.depends_on:
                    indeg[j] -= 1
                    if indeg[j] == 0:
                        ready.append(j)
        if len(order) != len(self.nodes):
            raise ValueError("plan graph has a cycle")
        return order

    @staticmethod
    def from_dicts(items: list[dict]) -> "PlanGraph":
        return PlanGraph([
            PlanNode(id=it["id"], tool=it["tool"], description=it.get("description", ""),
                     args=it.get("args", {}) or {}, capture=it.get("capture", {}) or {},
                     depends_on=it.get("depends_on", []) or [])
            for it in items
        ])


PLAN_SYSTEM = (
    "You are planning an AUTHORIZED penetration-test attack chain. Given the goal and "
    "known surface, output a DEPENDENCY GRAPH of steps that build on each other "
    "(e.g. leak a token, then use it to reach a privileged endpoint). "
    'Respond with ONLY JSON: {"nodes":[{"id","tool","description","args","capture","depends_on"}]}. '
    "args may reference an earlier step's captured value as \"${var}\". "
    "capture maps a variable name to a dotted path into the step result, e.g. "
    '{"token":"json.token"}. Use only the provided tools.'
)


def build_plan(llm, goal: str, surface: str, tool_catalog: str) -> PlanGraph:
    user = (f"GOAL: {goal}\n\nTOOLS:\n{tool_catalog}\n\nKNOWN SURFACE:\n{surface}\n\n"
            "Produce the attack-chain graph as JSON.")
    data = extract_json(llm.decide(PLAN_SYSTEM, user))
    return PlanGraph.from_dicts(data.get("nodes", []))
