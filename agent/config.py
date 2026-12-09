"""
Engine configuration for the agent.

Kept separate from scope.yaml on purpose:
  - scope.yaml      = technical scope boundary (not legal authorization).
  - agent.yaml      = the ENGINE settings (which brain, how fast, how autonomous).

Load order for any field: explicit arg > environment variable > agent.yaml > default.
Nothing here can widen scope; scope is enforced only by harness.ScopeGuard.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, asdict

import yaml


@dataclass
class LLMConfig:
    provider: str = "ollama"          # ollama | claude | openai | scripted
    model: str = "qwen35-9b-256k:latest"
    base_url: str = "http://localhost:11434"
    api_key_env: str = ""             # e.g. ANTHROPIC_API_KEY / OPENAI_API_KEY
    temperature: float = 0.1
    max_tokens: int = 1024
    num_ctx: int = 32768              # Ollama context window override
    redact_cloud_prompts: bool = True # locally scrub secrets and private IPs before hosted LLM calls
    pseudonymize_cloud_hosts: bool = True  # replace target hostnames/program in cloud prompts and de-alias locally
    cloud_send_bodies: bool = True    # set False to omit response body snippets from cloud prompts
    cloud_redact_emails: bool = True  # scrub email addresses in cloud prompts
    structured_output: bool = True    # use JSON-schema constrained output where supported


@dataclass
class LimitsConfig:
    max_steps: int = 40               # hard cap on agent iterations
    max_requests: int = 400           # hard cap on total HTTP requests
    wall_clock_seconds: int = 1800    # overall time budget
    bootstrap_recon: bool = True      # run initial recon_crawl automatically when surface is empty
    bootstrap_identities: bool = False  # create baseline A/B accounts from profile before step 1 when allowed
    max_tool_failures: int = 3        # recovery threshold before blocking a failing (tool, target)


@dataclass
class AutonomyConfig:
    # Tools that always need a human yes before they run (destructive-ish / noisy).
    require_approval_for: list = field(default_factory=lambda: [
        "create_identity", "check_reflected_xss", "check_blind_oast", "browser_handoff",
        "check_race_condition", "check_deserialization", "run_attack_chain", "http_request",
        "check_csrf", "check_jwt", "check_sqli", "check_business_logic",
    ])
    auto_approve: bool = False        # True = skip prompts unless listed in never_auto_approve
    auto_approve_tools: list = field(default_factory=list)  # granular tool allowlist (e.g. ["check_sqli"])
    never_auto_approve: list = field(default_factory=list)  # tools that still require interactive approval
    read_only: bool = False           # block state-changing / destructive tools and non-GET/HEAD/OPTIONS HTTP
    dry_run: bool = False             # plan and scope-check without executing active/state-changing tools


@dataclass
class EvidenceConfig:
    scrub_secrets: bool = True        # redact passwords/tokens/JWTs from logged bodies+URLs
    log_bodies: bool = True           # False = don't store request/response bodies at all
    max_snippet: int = 2000           # cap on stored body/response length
    persist_credentials: bool = False  # store test-account password/session in the state DB


@dataclass
class NetworkConfig:
    # Retries are only applied by GuardedSession to GET/HEAD/OPTIONS requests.
    retry_attempts: int = 2
    retry_backoff_seconds: float = 0.25
    retry_max_backoff_seconds: float = 2.0
    retry_max_after_seconds: float = 3.0


@dataclass
class MultiAgentConfig:
    enabled: bool = True
    checker_agents: int = 2
    parallel_checkers: bool = False
    planner_refresh_steps: int = 4
    context_max_chars: int = 6000
    recent_observations: int = 6
    verify_confirmed_findings: bool = True


@dataclass
class MCPConfig:
    enabled: bool = False
    servers: list[dict] = field(default_factory=list)
    connect_timeout_seconds: int = 15
    call_timeout_seconds: int = 120
    max_output_chars: int = 5000
    allow_env_inherit: bool = False   # False = pass minimal scrubbed env to stdio MCP servers


@dataclass
class PluginConfig:
    # SHA-256 pins keyed by Python module name in checks/ (without .py).
    sha256: dict[str, str] = field(default_factory=dict)
    isolate_subprocess: bool = True   # run non-builtin TOOL_PLUGIN modules in an isolated worker process


@dataclass
class BrowserConfig:
    stub_blocked_assets: bool = False # return empty 200 stubs for blocked third-party CSS/images


@dataclass
class OASTConfig:
    bind_host: str = "127.0.0.1"
    port: int = 0                     # 0 = pick a free port
    public_base: str = ""             # tunnel/collaborator URL for EXTERNAL targets


@dataclass
class ServicesConfig:
    # Utility services the IDENTITY layer may contact (NOT the target).
    # These bypass the target Scope Guard by design, because a temp-email
    # inbox is infrastructure, not the thing under test. Keep the list tiny.
    tempmail_api: str = "https://api.mail.tm"


@dataclass
class Config:
    goal: str = "Explore the target, map its attack surface, and safely test for access-control (IDOR) issues."
    start_url: str = ""
    scope_path: str = "scope.yaml"
    evidence_dir: str = "evidence"
    state_path: str = "evidence/state.db"
    llm: LLMConfig = field(default_factory=LLMConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    autonomy: AutonomyConfig = field(default_factory=AutonomyConfig)
    services: ServicesConfig = field(default_factory=ServicesConfig)
    oast: OASTConfig = field(default_factory=OASTConfig)
    evidence: EvidenceConfig = field(default_factory=EvidenceConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    multi_agent: MultiAgentConfig = field(default_factory=MultiAgentConfig)
    mcp: MCPConfig = field(default_factory=MCPConfig)
    plugins: PluginConfig = field(default_factory=PluginConfig)
    browser: BrowserConfig = field(default_factory=BrowserConfig)

    @staticmethod
    def load(path: str | None = None) -> "Config":
        raw: dict = {}
        if path and os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                raw = yaml.safe_load(f) or {}

        cfg = Config()
        cfg.goal = raw.get("goal", cfg.goal)
        cfg.start_url = raw.get("start_url", cfg.start_url)
        cfg.scope_path = raw.get("scope_path", cfg.scope_path)
        cfg.evidence_dir = raw.get("evidence_dir", cfg.evidence_dir)
        cfg.state_path = raw.get("state_path", cfg.state_path)

        for section, dc in (("llm", cfg.llm), ("limits", cfg.limits),
                            ("autonomy", cfg.autonomy), ("services", cfg.services),
                            ("oast", cfg.oast), ("evidence", cfg.evidence),
                            ("network", cfg.network), ("multi_agent", cfg.multi_agent),
                            ("mcp", cfg.mcp), ("plugins", cfg.plugins),
                            ("browser", cfg.browser)):
            for k, v in (raw.get(section) or {}).items():
                if hasattr(dc, k):
                    setattr(dc, k, v)

        # Environment overrides (handy for CI / quick swaps).
        cfg.llm.provider = os.getenv("AGENT_LLM_PROVIDER", cfg.llm.provider)
        cfg.llm.model = os.getenv("AGENT_LLM_MODEL", cfg.llm.model)
        cfg.llm.base_url = os.getenv("AGENT_LLM_BASE_URL", cfg.llm.base_url)
        if os.getenv("AGENT_AUTO_APPROVE"):
            cfg.autonomy.auto_approve = os.getenv("AGENT_AUTO_APPROVE") == "1"
        return cfg

    def to_dict(self) -> dict:
        return asdict(self)
