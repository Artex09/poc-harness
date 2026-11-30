"""
agent/ — the autonomous orchestration layer for poc-harness.

This package turns the existing safety + evidence + checks core into a
black-box AI penetration-testing agent:

    config.py        engine + LLM configuration
    llm.py           pluggable reasoning engine (Ollama / Claude / OpenAI / Scripted)
    state.py         SQLite memory: sitemap, endpoints, identities, sessions, findings
    governance.py    permission manager + human-in-the-loop over the Scope Guard
    tools.py         the tool registry the agent is allowed to call
    orchestrator.py  the plan -> act -> observe -> record loop
    cli.py           command-line entry point

Design principles (from the system spec):
  black-box, modular, tool-agnostic, stateful, human-in-the-loop, evidence-based.
Every network action still passes through harness.ScopeGuard first.
"""
