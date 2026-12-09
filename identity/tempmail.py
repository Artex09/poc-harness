"""
Temporary email identities via mail.tm (a free disposable-inbox API).

IMPORTANT scope note
--------------------
mail.tm is a UTILITY service, not the target. It is contacted with a plain
session that is deliberately OUTSIDE the target Scope Guard, because an email
inbox is test infrastructure. The only host this module ever talks to is the
configured services.tempmail_api. It never touches the target, and the target
Scope Guard still governs every request the agent makes against the target.

Interface:
    box = MailTmProvider().new_mailbox()        # -> {address, password, token}
    link = box.wait_for_link(pattern="verify")  # polls inbox for a verify URL

A MockEmailProvider is included so offline tests (and targets that don't need
email verification) work with no network at all.
"""
from __future__ import annotations

import random
import re
import string
import time

import requests


def _rand(n=12):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


class Mailbox:
    def __init__(self, provider, address, password, token):
        self.provider = provider
        self.address = address
        self.password = password
        self.token = token

    def messages(self) -> list:
        return self.provider._messages(self.token)

    def wait_for_link(self, pattern="http", timeout=90, interval=3) -> str | None:
        """Poll the inbox until a URL matching `pattern` arrives; return it or None."""
        deadline = time.time() + timeout
        rx = re.compile(r"https?://[^\s\"'<>]+")
        while time.time() < deadline:
            for m in self.messages():
                body = self.provider._body(self.token, m["id"])
                for url in rx.findall(body):
                    if pattern in url:
                        return url
            time.sleep(interval)
        return None

    def wait_for_code(self, pattern: str = r"\b\d{4,8}\b", timeout=90, interval=3) -> str | None:
        """Poll the inbox until a verification code matching `pattern` arrives."""
        deadline = time.time() + timeout
        rx = re.compile(pattern)
        while time.time() < deadline:
            for m in self.messages():
                body = self.provider._body(self.token, m["id"])
                match = rx.search(body or "")
                if match:
                    return match.group(1) if match.groups() else match.group(0)
            time.sleep(interval)
        return None


class MailTmProvider:
    def __init__(self, base="https://api.mail.tm", session: requests.Session | None = None):
        self.base = base.rstrip("/")
        self.s = session or requests.Session()
        self.s.headers.update({"Accept": "application/json"})

    def _domain(self) -> str:
        r = self.s.get(f"{self.base}/domains", timeout=30)
        r.raise_for_status()
        return r.json()["hydra:member"][0]["domain"]

    def new_mailbox(self) -> Mailbox:
        domain = self._domain()
        address = f"{_rand()}@{domain}"
        password = _rand(16)
        self.s.post(f"{self.base}/accounts",
                    json={"address": address, "password": password}, timeout=30).raise_for_status()
        tok = self.s.post(f"{self.base}/token",
                          json={"address": address, "password": password}, timeout=30)
        tok.raise_for_status()
        return Mailbox(self, address, password, tok.json()["token"])

    def _messages(self, token):
        r = self.s.get(f"{self.base}/messages",
                       headers={"Authorization": f"Bearer {token}"}, timeout=30)
        r.raise_for_status()
        return r.json().get("hydra:member", [])

    def _body(self, token, msg_id):
        r = self.s.get(f"{self.base}/messages/{msg_id}",
                       headers={"Authorization": f"Bearer {token}"}, timeout=30)
        r.raise_for_status()
        j = r.json()
        return (j.get("text") or "") + " " + " ".join(j.get("html") or [])


class MockEmailProvider:
    """No-network provider: hands out addresses that need no verification."""
    def new_mailbox(self) -> Mailbox:
        box = Mailbox(self, f"{_rand()}@mock.local", _rand(16), "mock-token")
        return box

    def _messages(self, token):
        return []

    def _body(self, token, msg_id):
        return ""


class LocalHttpInboxProvider:
    """Local Mailpit/MailHog-style HTTP inbox provider for self-hosted test apps."""

    def __init__(self, base_url: str = "http://127.0.0.1:8025",
                 domain: str = "local.test", session: requests.Session | None = None):
        self.base = base_url.rstrip("/")
        self.domain = domain
        self.s = session or requests.Session()
        self._mailboxes: dict[str, str] = {}

    def new_mailbox(self) -> Mailbox:
        address = f"{_rand()}@{self.domain}"
        password = _rand(16)
        self._mailboxes[address] = address
        return Mailbox(self, address, password, address)

    def _messages(self, token):
        # Supports Mailpit (/api/v1/messages) and MailHog (/api/v2/messages).
        for path in ("/api/v1/messages", "/api/v2/messages"):
            try:
                r = self.s.get(f"{self.base}{path}", timeout=10)
                if r.status_code != 200:
                    continue
                data = r.json()
                items = data.get("messages") or data.get("items") or []
                matched = []
                for msg in items:
                    raw = str(msg)
                    if not token or token in raw:
                        msg_id = msg.get("ID") or msg.get("id") or msg.get("Id")
                        if msg_id:
                            matched.append({"id": msg_id, "raw": msg})
                return matched
            except Exception:
                continue
        return []

    def _body(self, token, msg_id):
        for path in (f"/api/v1/message/{msg_id}", f"/api/v1/messages/{msg_id}", f"/api/v2/messages/{msg_id}"):
            try:
                r = self.s.get(f"{self.base}{path}", timeout=10)
                if r.status_code == 200:
                    data = r.json()
                    if "Text" in data or "HTML" in data:
                        return f"{data.get('Text') or ''} {data.get('HTML') or ''}"
                    if "Content" in data and isinstance(data["Content"], dict):
                        return str(data["Content"].get("Body") or "")
                    return f"{data.get('text') or ''} {data.get('html') or ''}"
            except Exception:
                continue
        return ""
