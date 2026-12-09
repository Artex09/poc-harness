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
import re
import string

from harness import GuardedSession, ScopeViolation
from .tempmail import MockEmailProvider


_MANUAL_CHALLENGE_RX = re.compile(
    r"(?i)(g-recaptcha|h-captcha|hcaptcha|cf-turnstile|turnstile|captcha|"
    r"two[- ]factor|2fa|multi[- ]factor|mfa|authenticator code|enter.*otp)"
)


def _rand(n=6):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _looks_like_jwt(value: str) -> bool:
    return isinstance(value, str) and value.count(".") == 2 and value.startswith("eyJ")


class Identity:
    def __init__(self, label, email, password, session: GuardedSession):
        self.label = label
        self.email = email
        self.password = password
        self.session = session
        self.object_ids: list[str] = []     # objects this identity owns (for IDOR ground truth)
        self.status: str = "new"
        self.verified: bool = False
        self.manual_action_required: bool = False
        self.manual_reason: str = ""
        self.mailbox = None
        self.register_spec: dict | None = None
        self.login_spec: dict | None = None
        self.verify_spec: dict | None = None
        self.cleanup_spec: dict | None = None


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

    def _post(self, sess, spec, email, password, extra: dict | None = None):
        """POST/request a register/login form. Supports form-encoded OR JSON bodies."""
        extra = extra or {}
        fields = {}
        for k, v in (spec.get("fields") or {}).items():
            val = self._fill(str(v), email, password)
            for ek, ev in extra.items():
                val = val.replace(f"{{{ek}}}", str(ev))
            fields[k] = val
        method = spec.get("method", "POST").upper()
        kw = {"json": fields} if spec.get("content") == "json" else {"data": fields}
        if spec.get("headers"):
            kw["headers"] = dict(spec["headers"])
        return sess.request(method, spec["url"], **kw)

    @staticmethod
    def _has_manual_challenge(resp) -> bool:
        text = getattr(resp, "text", "") or ""
        return bool(_MANUAL_CHALLENGE_RX.search(text[:8000]))

    @staticmethod
    def _has_auth_material(sess: GuardedSession) -> dict:
        cookies = {c.name: c.value for c in sess.s.cookies}
        auth_hdr = ""
        for k, v in sess.s.headers.items():
            if k.lower() == "authorization" and str(v).strip():
                auth_hdr = str(v).strip()
                break
        jwt_cookie = next((c.name for c in sess.s.cookies if _looks_like_jwt(c.value)), "")
        has_jwt = bool(jwt_cookie) or (
            auth_hdr.lower().startswith("bearer ") and _looks_like_jwt(auth_hdr[7:].strip())
        )
        return {
            "has_cookie": bool(cookies),
            "cookie_names": sorted(cookies),
            "has_bearer": bool(auth_hdr),
            "has_jwt": has_jwt,
            "jwt_cookie": jwt_cookie or None,
        }

    def _apply_auth_response(self, sess: GuardedSession, resp, spec: dict) -> None:
        tok_path = spec.get("token_json_path")
        if tok_path:
            try:
                token = self._dig(resp.json(), tok_path)
                if token:
                    header_name = spec.get("token_header", "Authorization")
                    prefix = spec.get("token_prefix", "Bearer ")
                    sess.s.headers[header_name] = f"{prefix}{token}"
                    return
            except Exception:
                pass
        # Auto-detect common JWT JSON fields if token_json_path wasn't explicitly set.
        try:
            body = resp.json()
        except Exception:
            return
        if isinstance(body, dict):
            for candidate_path in ("token", "access_token", "jwt", "authentication.token", "data.token"):
                token = self._dig(body, candidate_path)
                if isinstance(token, str) and _looks_like_jwt(token):
                    sess.s.headers["Authorization"] = f"Bearer {token}"
                    return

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

    def _verify_email_workflow(self, ident: Identity, verify_spec: dict) -> tuple[bool, str]:
        """Poll inbox for a verification link/code and verify through ScopeGuard."""
        box = ident.mailbox
        if box is None:
            return False, "no mailbox available for verification"
        if isinstance(self.email_provider, MockEmailProvider):
            return False, "email verification required but MockEmailProvider cannot receive messages"

        timeout = int(verify_spec.get("timeout", 60))
        interval = int(verify_spec.get("interval", 2))
        mode = str(verify_spec.get("mode", "link")).lower()
        if mode == "code":
            code = box.wait_for_code(
                pattern=verify_spec.get("code_regex", r"\b\d{4,8}\b"),
                timeout=timeout, interval=interval,
            )
            if not code:
                return False, "verification code not received before timeout"
            submit_spec = verify_spec.get("submit_spec")
            if not isinstance(submit_spec, dict) or not submit_spec.get("url"):
                return False, "verification code received but verify_spec.submit_spec is missing"
            resp = self._post(ident.session, submit_spec, ident.email, ident.password, extra={"code": code})
            ok = resp.status_code in submit_spec.get("success_status", [200, 204, 302])
            return ok, f"verify code status {resp.status_code}"

        link = box.wait_for_link(
            pattern=verify_spec.get("link_pattern", "http"),
            timeout=timeout, interval=interval,
        )
        if not link:
            return False, "verification link not received before timeout"
        # Critical SSRF boundary: validate extracted link against ScopeGuard before fetching.
        try:
            self.guard.check(link, "GET")
        except ScopeViolation as exc:
            return False, f"verification link blocked by ScopeGuard: {exc}"
        resp = ident.session.get(link)
        self._apply_auth_response(ident.session, resp, verify_spec)
        ok = resp.status_code in verify_spec.get("success_status", [200, 204, 302])
        return ok, f"verify link status {resp.status_code}"

    def create(self, label, register_spec: dict, login_spec: dict | None = None,
               verify_spec: dict | None = None, cleanup_spec: dict | None = None) -> Identity:
        """Register a fresh account and return an Identity with verified session state."""
        box = self.email_provider.new_mailbox()
        email, password = box.address, box.password
        sess = GuardedSession(self.guard, self.evidence_dir, label=label)
        ident = Identity(label, email, password, sess)
        ident.mailbox = box
        ident.register_spec = dict(register_spec)
        ident.login_spec = dict(login_spec) if login_spec else None
        effective_verify = verify_spec or register_spec.get("verify_spec")
        ident.verify_spec = dict(effective_verify) if effective_verify else None
        ident.cleanup_spec = dict(cleanup_spec) if cleanup_spec else None

        r = self._post(sess, register_spec, email, password)
        ok = r.status_code in register_spec.get("success_status", [200, 201, 302])
        if ok:
            self._apply_auth_response(sess, r, register_spec)
        status = "registered" if ok else "register-failed"
        notes = f"register {r.status_code}"

        if self._has_manual_challenge(r):
            ok = False
            status = "manual-action-required"
            ident.manual_action_required = True
            ident.manual_reason = "CAPTCHA or MFA challenge detected during registration"
            notes = ident.manual_reason

        if ok and effective_verify:
            v_ok, v_note = self._verify_email_workflow(ident, effective_verify)
            notes = f"{notes}; {v_note}"
            if not v_ok:
                ok = False
                status = "verification-required"
                ident.manual_action_required = True
                ident.manual_reason = v_note

        # Some apps need an explicit login after registration.
        if ok and login_spec:
            lr = self._post(sess, login_spec, email, password)
            ok = lr.status_code in login_spec.get("success_status", [200, 302])
            if self._has_manual_challenge(lr):
                ok = False
                status = "manual-action-required"
                ident.manual_action_required = True
                ident.manual_reason = "CAPTCHA or MFA challenge detected during login"
                notes = ident.manual_reason
            else:
                if ok:
                    self._apply_auth_response(sess, lr, login_spec)
                auth_info = self._has_auth_material(sess)
                # Confirm authentication actually yielded session material unless explicitly waived.
                requires_auth_material = login_spec.get("require_auth_material", True)
                if ok and requires_auth_material and not (auth_info["has_cookie"] or auth_info["has_bearer"]):
                    ok = False
                    status = "login-no-session"
                    notes = f"login {lr.status_code} returned no cookie or bearer token"
                else:
                    status = "logged-in" if ok else "login-failed"
                    notes = f"login {lr.status_code}"
                    ident.verified = ok

        if ok and not login_spec:
            auth_info = self._has_auth_material(sess)
            ident.verified = bool(auth_info["has_cookie"] or auth_info["has_bearer"])
            if ident.verified:
                status = "logged-in"

        ident.status = status
        self.state.add_identity(label, email=email, password=password, status=status, notes=notes)
        self.identities[label] = ident
        self.state.set_session(label, label, dict(sess.s.cookies),
                               {k: v for k, v in sess.s.headers.items()})
        token = box.token if getattr(self.state, "persist_credentials", False) else "<redacted>"
        self.state.note(f"identity:{label}", {"email": email, "mailbox_token": token})
        return ident

    def login(self, label: str, login_spec: dict, email: str = "", password: str = "") -> Identity:
        """Authenticate an identity (existing or provided credentials) via login_spec."""
        existing = self.identities.get(label)
        if existing is not None:
            sess = existing.session
            email = email or existing.email
            password = password or existing.password
            ident = existing
        else:
            sess = GuardedSession(self.guard, self.evidence_dir, label=label)
            ident = Identity(label, email, password, sess)
        ident.login_spec = dict(login_spec)
        lr = self._post(sess, login_spec, email, password)
        ok = lr.status_code in login_spec.get("success_status", [200, 302])
        if self._has_manual_challenge(lr):
            ident.status = "manual-action-required"
            ident.verified = False
            ident.manual_action_required = True
            ident.manual_reason = "CAPTCHA or MFA challenge detected during login"
        else:
            if ok:
                self._apply_auth_response(sess, lr, login_spec)
            auth_info = self._has_auth_material(sess)
            requires_auth_material = login_spec.get("require_auth_material", True)
            if ok and requires_auth_material and not (auth_info["has_cookie"] or auth_info["has_bearer"]):
                ident.status = "login-no-session"
                ident.verified = False
            else:
                ident.status = "logged-in" if ok else "login-failed"
                ident.verified = ok
        self.identities[label] = ident
        self.state.add_identity(label, email=email, password=password,
                                status=ident.status, notes=f"login {lr.status_code}")
        self.state.set_session(label, label, dict(sess.s.cookies),
                               {k: v for k, v in sess.s.headers.items()})
        return ident

    def verify_session(self, label: str, verify_url: str = "",
                       expected_marker: str = "", unauth_marker: str = "") -> dict:
        """Verify whether an identity currently holds a valid, active session."""
        ident = self.identities.get(label)
        if not ident:
            return {"ok": False, "valid": False, "error": f"unknown identity {label!r}"}
        auth_info = self._has_auth_material(ident.session)
        if not verify_url:
            valid = bool(auth_info["has_cookie"] or auth_info["has_bearer"])
            ident.verified = valid
            return {"ok": True, "valid": valid, "label": label, **auth_info}

        resp = ident.session.get(verify_url)
        valid = 200 <= resp.status_code < 400
        if resp.status_code in (401, 403):
            valid = False
        if expected_marker and expected_marker not in resp.text:
            valid = False
        if unauth_marker and unauth_marker in resp.text:
            valid = False
        # Compare against anonymous baseline if no explicit markers were supplied.
        if valid and not expected_marker and not unauth_marker:
            anon_sess = GuardedSession(self.guard, self.evidence_dir, label=f"verify-anon-{label}")
            try:
                anon_resp = anon_sess.get(verify_url)
                if anon_resp.status_code == resp.status_code and anon_resp.text == resp.text:
                    valid = False
            finally:
                anon_sess.s.close()
        ident.verified = valid
        ident.status = "logged-in" if valid else "session-expired"
        self.state.add_identity(label, email=ident.email, password=ident.password,
                                status=ident.status, notes=f"verify {resp.status_code}")
        return {"ok": True, "valid": valid, "status": resp.status_code, "label": label, **auth_info}

    def reauthenticate(self, label: str) -> dict:
        """Safely re-establish an identity session using its stored login_spec."""
        ident = self.identities.get(label)
        if not ident:
            return {"ok": False, "error": f"unknown identity {label!r}"}
        if not ident.login_spec:
            return {"ok": False, "error": f"identity {label!r} has no login_spec for re-authentication"}
        # Re-auth is a best-effort recovery step invoked from the failure handler;
        # a network/transport failure here must be reported, never raised, so the
        # recovery controller cannot itself crash the run it is trying to rescue.
        try:
            updated = self.login(label, ident.login_spec, ident.email, ident.password)
        except Exception as exc:
            from harness import scrub_secrets
            return {"ok": False, "label": label, "error": scrub_secrets(str(exc))[:300]}
        return {"ok": updated.verified, "label": label, "status": updated.status,
                "manual_action_required": updated.manual_action_required}

    def session_capabilities(self) -> dict[str, dict]:
        """Return non-secret auth capabilities for every registered identity."""
        caps = {}
        for label, ident in self.identities.items():
            info = self._has_auth_material(ident.session)
            caps[label] = {
                "status": ident.status,
                "verified": ident.verified,
                "manual_action_required": ident.manual_action_required,
                **info,
            }
        return caps

    def cleanup_all(self) -> list[dict]:
        """Run configured cleanup_spec hooks for identities created in this run."""
        results = []
        for label, ident in self.identities.items():
            if not ident.cleanup_spec:
                continue
            try:
                resp = self._post(ident.session, ident.cleanup_spec, ident.email, ident.password)
                results.append({"label": label, "status": resp.status_code, "ok": resp.status_code < 400})
            except Exception as exc:
                results.append({"label": label, "ok": False, "error": str(exc)[:200]})
        return results

    def get(self, label) -> Identity | None:
        return self.identities.get(label)
