"""
The reasoning engine — pluggable, so the brain is swappable without touching
the orchestrator (spec principle: tool-agnostic / modular).

Four backends:
  OllamaLLM   -> local, free, default. Uses /api/chat with format=json.
  ClaudeLLM   -> Anthropic API (anthropic SDK).
  OpenAILLM   -> OpenAI or any OpenAI-compatible endpoint (openai SDK).
  ScriptedLLM -> returns canned actions; used for deterministic offline tests.

All of them expose the same tiny contract:

    llm.decide(system: str, user: str) -> str      # returns raw text (ideally JSON)

The orchestrator asks for a JSON object describing the next action, so we also
ship a tolerant extract_json() that survives models that wrap JSON in prose or
```json fences.
"""
from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlparse

import requests

from .config import LLMConfig
from harness import redact_cloud_prompt


ACTION_JSON_SCHEMA = {
    "type": "object",
    "required": ["thought", "action", "args"],
    "properties": {
        "thought": {"type": "string"},
        "action": {"type": "string"},
        "args": {"type": "object"},
    },
    "additionalProperties": True,
}


class CloudPromptSanitizer:
    """Reduce sensitive target disclosure before hosted LLM calls.

    Scrubs secrets/private IPs/emails per LLMConfig and optionally replaces
    public target hostnames with deterministic reversible pseudonyms
    (e.g. target-host-1.example) so reasoning preserves URL structure while
    hiding the target domain. De-aliasing restores real hosts in tool args.
    Note: this reduces exposure but is not complete anonymization.
    """

    def __init__(self, cfg: LLMConfig):
        self.cfg = cfg
        self._host_to_alias: dict[str, str] = {}
        self._alias_to_host: dict[str, str] = {}
        self._counter = 0

    def register_hosts_from_text(self, text: str) -> None:
        if not getattr(self.cfg, "pseudonymize_cloud_hosts", True):
            return
        for match in re.findall(r"https?://([A-Za-z0-9.\-]+(?::\d+)?)", text or ""):
            host = match.split(":", 1)[0].lower()
            self._register_host(host)
        for line in (text or "").splitlines():
            if line.startswith("IN-SCOPE HOSTS:"):
                raw_hosts = line.split(":", 1)[1]
                for item in raw_hosts.split(","):
                    host = item.strip().lstrip("*.").split(":", 1)[0].lower()
                    self._register_host(host)

    def _register_host(self, host: str) -> None:
        if not host or host in ("localhost", "<local-host>", "<private-ip>") or "." not in host:
            return
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_global:
                return
        except ValueError:
            pass
        if host not in self._host_to_alias:
            self._counter += 1
            alias = f"target-host-{self._counter}.example"
            self._host_to_alias[host] = alias
            self._alias_to_host[alias] = host

    def sanitize(self, text: str) -> str:
        value = text or ""
        if not getattr(self.cfg, "redact_cloud_prompts", True):
            return value
        self.register_hosts_from_text(value)
        if not getattr(self.cfg, "cloud_send_bodies", True):
            value = re.sub(
                r'("body"\s*:\s*)"(?:[^"\\]|\\.)*"',
                r'\1"<omitted by cloud_send_bodies=false>"',
                value,
            )
        value = redact_cloud_prompt(
            value,
            redact_pii=bool(getattr(self.cfg, "cloud_redact_emails", True)),
        )
        if getattr(self.cfg, "pseudonymize_cloud_hosts", True) and self._host_to_alias:
            for host in sorted(self._host_to_alias, key=len, reverse=True):
                alias = self._host_to_alias[host]
                value = re.sub(rf"(?i)(?<![A-Za-z0-9.\-]){re.escape(host)}(?![A-Za-z0-9.\-])", alias, value)
        return value

    def restore(self, text: str) -> str:
        value = text or ""
        if not getattr(self.cfg, "pseudonymize_cloud_hosts", True) or not self._alias_to_host:
            return value
        for alias, host in self._alias_to_host.items():
            value = re.sub(rf"(?i)\b{re.escape(alias)}\b", host, value)
        return value


# --------------------------------------------------------------------------- #
# JSON extraction — models are messy; be forgiving.
# --------------------------------------------------------------------------- #
def extract_json(text: str) -> dict:
    """Pull the first well-formed JSON object out of a model response."""
    if not text:
        raise ValueError("empty model response")
    # Strip ```json ... ``` fences if present.
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    # Fast path.
    try:
        return json.loads(text)
    except Exception:
        pass
    # Brace-matching scan for the first balanced {...}.
    start = text.find("{")
    while start != -1:
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(text)):
            c = text[i]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        chunk = text[start:i + 1]
                        try:
                            return json.loads(chunk)
                        except Exception:
                            break
        start = text.find("{", start + 1)
    raise ValueError(f"no JSON object found in model response: {text[:200]!r}")


# --------------------------------------------------------------------------- #
# Backends
# --------------------------------------------------------------------------- #
class LLM:
    name = "base"

    def __init__(self):
        self.last_usage: dict[str, int] = {}
        self.total_tokens: int = 0
        self.prompt_tokens: int = 0
        self.completion_tokens: int = 0

    def _record_usage(self, prompt_tokens: int = 0, completion_tokens: int = 0) -> None:
        pt = max(0, int(prompt_tokens or 0))
        ct = max(0, int(completion_tokens or 0))
        self.last_usage = {"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}
        self.prompt_tokens += pt
        self.completion_tokens += ct
        self.total_tokens += pt + ct

    def decide(self, system: str, user: str) -> str:
        raise NotImplementedError


class OllamaLLM(LLM):
    name = "ollama"

    def __init__(self, cfg: LLMConfig):
        super().__init__()
        self.cfg = cfg
        self.url = cfg.base_url.rstrip("/") + "/api/chat"
        self._schema_supported = bool(getattr(cfg, "structured_output", True))

    def decide(self, system: str, user: str) -> str:
        fmt = ACTION_JSON_SCHEMA if self._schema_supported else "json"
        payload = {
            "model": self.cfg.model,
            "stream": False,
            "format": fmt,                    # force valid JSON (or schema) out of the model
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "options": {
                "temperature": self.cfg.temperature,
                "num_ctx": self.cfg.num_ctx,
            },
        }
        r = requests.post(self.url, json=payload, timeout=600)
        if r.status_code == 400 and self._schema_supported:
            # Older Ollama versions only accept format="json".
            self._schema_supported = False
            payload["format"] = "json"
            r = requests.post(self.url, json=payload, timeout=600)
        r.raise_for_status()
        data = r.json()
        self._record_usage(data.get("prompt_eval_count", 0), data.get("eval_count", 0))
        return (data.get("message") or {}).get("content", "")


class ClaudeLLM(LLM):
    name = "claude"

    def __init__(self, cfg: LLMConfig):
        super().__init__()
        import os
        import anthropic
        key = os.getenv(cfg.api_key_env or "ANTHROPIC_API_KEY", "")
        if not key:
            raise RuntimeError(
                f"Claude provider needs an API key in ${cfg.api_key_env or 'ANTHROPIC_API_KEY'}."
            )
        self.cfg = cfg
        self.client = anthropic.Anthropic(api_key=key)
        self.sanitizer = CloudPromptSanitizer(cfg)

    def decide(self, system: str, user: str) -> str:
        system = self.sanitizer.sanitize(system)
        user = self.sanitizer.sanitize(user)
        msg = self.client.messages.create(
            model=self.cfg.model,
            max_tokens=self.cfg.max_tokens,
            temperature=self.cfg.temperature,
            system=system + "\n\nRespond with ONLY a single JSON object, no prose.",
            messages=[{"role": "user", "content": user}],
        )
        usage = getattr(msg, "usage", None)
        if usage is not None:
            self._record_usage(getattr(usage, "input_tokens", 0), getattr(usage, "output_tokens", 0))
        raw = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
        return self.sanitizer.restore(raw)


class OpenAILLM(LLM):
    name = "openai"

    def __init__(self, cfg: LLMConfig):
        super().__init__()
        import os
        from openai import OpenAI
        key = os.getenv(cfg.api_key_env or "OPENAI_API_KEY", "") or "not-needed"
        base = cfg.base_url if cfg.base_url and "11434" in cfg.base_url else None
        # If pointed at Ollama's base, use its OpenAI-compatible /v1 endpoint.
        if base:
            base = base.rstrip("/") + "/v1"
        self.cfg = cfg
        self.client = OpenAI(api_key=key, base_url=base) if base else OpenAI(api_key=key)
        self.sanitizer = CloudPromptSanitizer(cfg)

    def decide(self, system: str, user: str) -> str:
        system = self.sanitizer.sanitize(system)
        user = self.sanitizer.sanitize(user)
        resp = self.client.chat.completions.create(
            model=self.cfg.model,
            temperature=self.cfg.temperature,
            max_tokens=self.cfg.max_tokens,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        usage = getattr(resp, "usage", None)
        if usage is not None:
            self._record_usage(getattr(usage, "prompt_tokens", 0), getattr(usage, "completion_tokens", 0))
        raw = resp.choices[0].message.content or ""
        return self.sanitizer.restore(raw)


class ScriptedLLM(LLM):
    """
    Deterministic engine for offline tests. Feed it either:
      - a list of dicts/strings (returned in order), or
      - a callable(system, user, step) -> dict/str.
    When the script is exhausted it returns a 'finish' action.
    """
    name = "scripted"

    def __init__(self, script):
        super().__init__()
        self.script = script
        self.step = 0

    def decide(self, system: str, user: str) -> str:
        if callable(self.script):
            out = self.script(system, user, self.step)
        else:
            out = self.script[self.step] if self.step < len(self.script) else \
                {"thought": "script exhausted", "action": "finish",
                 "args": {"summary": "Scripted run complete."}}
        self.step += 1
        return out if isinstance(out, str) else json.dumps(out)


def build_llm(cfg: LLMConfig, scripted=None) -> LLM:
    if cfg.provider == "scripted" or scripted is not None:
        return ScriptedLLM(scripted or [])
    if cfg.provider == "ollama":
        return OllamaLLM(cfg)
    if cfg.provider == "claude":
        return ClaudeLLM(cfg)
    if cfg.provider == "openai":
        return OpenAILLM(cfg)
    raise ValueError(f"unknown LLM provider: {cfg.provider!r}")
