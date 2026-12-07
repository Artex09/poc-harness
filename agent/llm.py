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

import json
import re

import requests

from .config import LLMConfig
from harness import redact_cloud_prompt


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

    def decide(self, system: str, user: str) -> str:
        raise NotImplementedError


class OllamaLLM(LLM):
    name = "ollama"

    def __init__(self, cfg: LLMConfig):
        self.cfg = cfg
        self.url = cfg.base_url.rstrip("/") + "/api/chat"

    def decide(self, system: str, user: str) -> str:
        payload = {
            "model": self.cfg.model,
            "stream": False,
            "format": "json",                 # force valid JSON out of the model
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
        r.raise_for_status()
        data = r.json()
        return (data.get("message") or {}).get("content", "")


class ClaudeLLM(LLM):
    name = "claude"

    def __init__(self, cfg: LLMConfig):
        import os
        import anthropic
        key = os.getenv(cfg.api_key_env or "ANTHROPIC_API_KEY", "")
        if not key:
            raise RuntimeError(
                f"Claude provider needs an API key in ${cfg.api_key_env or 'ANTHROPIC_API_KEY'}."
            )
        self.cfg = cfg
        self.client = anthropic.Anthropic(api_key=key)

    def decide(self, system: str, user: str) -> str:
        if self.cfg.redact_cloud_prompts:
            system = redact_cloud_prompt(system)
            user = redact_cloud_prompt(user)
        msg = self.client.messages.create(
            model=self.cfg.model,
            max_tokens=self.cfg.max_tokens,
            temperature=self.cfg.temperature,
            system=system + "\n\nRespond with ONLY a single JSON object, no prose.",
            messages=[{"role": "user", "content": user}],
        )
        return "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")


class OpenAILLM(LLM):
    name = "openai"

    def __init__(self, cfg: LLMConfig):
        import os
        from openai import OpenAI
        key = os.getenv(cfg.api_key_env or "OPENAI_API_KEY", "") or "not-needed"
        base = cfg.base_url if cfg.base_url and "11434" in cfg.base_url else None
        # If pointed at Ollama's base, use its OpenAI-compatible /v1 endpoint.
        if base:
            base = base.rstrip("/") + "/v1"
        self.cfg = cfg
        self.client = OpenAI(api_key=key, base_url=base) if base else OpenAI(api_key=key)

    def decide(self, system: str, user: str) -> str:
        if self.cfg.redact_cloud_prompts:
            system = redact_cloud_prompt(system)
            user = redact_cloud_prompt(user)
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
        return resp.choices[0].message.content or ""


class ScriptedLLM(LLM):
    """
    Deterministic engine for offline tests. Feed it either:
      - a list of dicts/strings (returned in order), or
      - a callable(system, user, step) -> dict/str.
    When the script is exhausted it returns a 'finish' action.
    """
    name = "scripted"

    def __init__(self, script):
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
