# Multi-agent run mode

Live LLM runs use three role-separated agents by default. They share the
configured provider and model, but each has its own role prompt and stateless
LLM client. Scripted runs keep their existing deterministic action sequence.

## Roles

1. **Planner** turns the goal, bounded attack surface, and shared run memory into
   up to `checker_agents` investigation workstreams. It refreshes the plan every
   `planner_refresh_steps` actions.
2. **Checkers** independently propose one tool call for their assigned
   workstream. They cannot execute it. The coordinator validates the tool name,
   arguments, and required parameters, then selects a single proposal.
3. **Verifier** reviews structured evidence after a tool returns
   `confirmed=true`. It records a supported, challenged, or uncertain assessment
   for the audit trail. The verifier cannot create findings or override the
   deterministic check result.

The main `Orchestrator` remains the only dispatcher. It authorizes the selected
action through `PermissionManager`, and the existing tool handlers send traffic
through the scope-checked `GuardedSession`. Checker proposals never perform
network activity. With `parallel_checkers: true`, only model proposal calls run
concurrently; target tools still execute one at a time.

## Bounded shared context

`RunContext` stores at most a configured number of compact recent observations,
the latest tool-confirmed findings, run totals, and current workstreams. It does
not retain raw responses or full agent transcripts. Older action details age
out into a small per-tool digest with action, confirmation, and error counts
plus the latest compact result. The durable SQLite surface and findings remain
available as structured state. Surface summaries reserve space for findings,
identities, pages, and endpoints, cap entries and characters, and scrub
secret-looking values before going into prompts.

## Configuration

```yaml
multi_agent:
  enabled: true
  checker_agents: 2
  parallel_checkers: false
  planner_refresh_steps: 4
  context_max_chars: 6000
  recent_observations: 6
  verify_confirmed_findings: true
```

Set `enabled: false` to use the original single-agent loop. If role planning or
all checker proposals fail to produce a valid action, the orchestrator also
falls back to that loop for the current step. The number of LLM calls is higher
than single-agent mode; increasing checker count or enabling parallel proposals
can increase provider load and spend.
