"""
Multi-identity session management.

The agent proves access-control bugs by holding SEVERAL identities at once
(attacker A, victim B, anonymous) and comparing what each can reach. This
manager mints a GuardedSession per identity, so every identity is still bound
by the target Scope Guard, rate limit, and evidence capture.

register_spec / login_spec describe the target's own forms, e.g.:

    register_spec = {
        "url": "https://target/register",
        "method": "POST",
        "fields": {"email": "{email}", "password": "{password}", "name": "qa-{rand}"},
        "success_status": [200, 302],
    }

Placeholders {email} {password} {rand} are filled per identity. Cookies set by
the response are captured onto that identity's session. For targets that need
email verification, pass an email provider and a verify step (handled by the
orchestrator via Mailbox.wait_for_link).
"""
from __future__ import annotations

import random
import string

from harness import GuardedSession
from .tempmail import MockEmailProvider


def _rand(n=6):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


class Identity:
    def __init__(self, label, email, password, session: GuardedSession):
        self.label = label
        self.email = email
        self.password = password
        self.session = session
        self.object_ids: list[str] = []     # objects this identity owns (for IDOR ground truth)


class AccountManager:
    def __init__(self, guard, evidence_dir, state, email_provider=None):
        self.guard = guard
        self.evidence_dir = evidence_dir
        self.state = state
        self.email_provider = email_provider or MockEmailProvider()
        self.identities: dict[str, Identity] = {}

    def anonymous(self, label="anon") -> Identity:
        sess = GuardedSession(self.guard, self.evidence_dir, label=label)
        ident = Identity(label, "", "", sess)
        self.identities[label] = ident
        self.state.add_identity(label, status="anonymous", notes="no auth")
        return ident

    def _fill(self, template: str, email: str, password: str) -> str:
        return (template.replace("{email}", email)
                        .replace("{password}", password)
                        .replace("{rand}", _rand()))

    def _post(self, sess, spec, email, password):
        """POST a register/login form. Supports form-encoded OR JSON bodies."""
        fields = {k: self._fill(v, email, password) for k, v in spec["fields"].items()}
        method = spec.get("method", "POST").upper()
        kw = {"json": fields} if spec.get("content") == "json" else {"data": fields}
        return sess.request(method, spec["url"], **kw)

    @staticmethod
    def _dig(obj, path):
        """Pull a nested value out of a JSON response, e.g. 'authentication.token'."""
        cur = obj
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return None
        return cur

    def create(self, label, register_spec: dict, login_spec: dict | None = None) -> Identity:
        """Register a fresh account and return a logged-in Identity."""
        box = self.email_provider.new_mailbox()
        email, password = box.address, box.password
        sess = GuardedSession(self.guard, self.evidence_dir, label=label)

        r = self._post(sess, register_spec, email, password)
        ok = r.status_code in register_spec.get("success_status", [200, 201, 302])
        self.state.add_identity(label, email=email, password=password,
                                status="registered" if ok else "register-failed",
                                notes=f"register {r.status_code}")

        # Some apps need an explicit login after registration.
        if ok and login_spec:
            lr = self._post(sess, login_spec, email, password)
            ok = lr.status_code in login_spec.get("success_status", [200, 302])
            # Many APIs return a JWT in the body instead of a cookie — carry it.
            tok_path = login_spec.get("token_json_path")
            if ok and tok_path:
                try:
                    token = self._dig(lr.json(), tok_path)
                    if token:
                        sess.s.headers["Authorization"] = f"Bearer {token}"
                except Exception:
                    pass
            self.state.add_identity(label, email=email, password=password,
                                    status="logged-in" if ok else "login-failed",
                                    notes=f"login {lr.status_code}")

        ident = Identity(label, email, password, sess)
        self.identities[label] = ident
        self.state.set_session(label, label, dict(sess.s.cookies),
                               {k: v for k, v in sess.s.headers.items()})
        token = box.token if getattr(self.state, "persist_credentials", False) else "<redacted>"
        self.state.note(f"identity:{label}", {"email": email, "mailbox_token": token})
        return ident

    def get(self, label) -> Identity | None:
        return self.identities.get(label)
