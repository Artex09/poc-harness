"""
State & Memory — the agent's persistent brain between steps and between runs.

A single SQLite file (evidence/state.db) holds everything the agent has learned:
  pages        the sitemap it has crawled
  endpoints    forms / API routes + their parameters
  identities   test accounts it owns (email, creds, status)
  sessions     live auth sessions keyed to an identity
  findings     confirmed / unconfirmed check verdicts
  events       the audit log — every decision and action, in order

Why SQLite and not a vector DB (yet): the state here is structured and
relational (which account owns which object, which param reflects), so rows
beat embeddings. A vector store can be bolted on later for recalling prose
notes across long runs — the interface below hides the storage choice.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import sqlite3
import threading
from contextlib import contextmanager

from harness import scrub_secrets


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


_SENSITIVE_EVENT_KEY = re.compile(
    r"(?i)(password|passwd|token|secret|authorization|cookie|api[_-]?key|"
    r"request[_-]?data|json[_-]?body|payload|^headers?$|^body$|^data$)"
)


def _safe_event_value(value, key=""):
    if _SENSITIVE_EVENT_KEY.search(str(key)):
        return "<redacted>"
    if isinstance(value, dict):
        return {str(k): _safe_event_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_event_value(item) for item in value]
    if isinstance(value, str):
        return scrub_secrets(value)
    return value


SCHEMA = """
CREATE TABLE IF NOT EXISTS pages (
    url TEXT PRIMARY KEY, title TEXT, status INTEGER,
    discovered_from TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    method TEXT, url TEXT, params TEXT, kind TEXT, source TEXT, ts TEXT,
    UNIQUE(method, url, params)
);
CREATE TABLE IF NOT EXISTS identities (
    label TEXT PRIMARY KEY, email TEXT, password TEXT,
    status TEXT, notes TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    label TEXT PRIMARY KEY, identity TEXT, cookies TEXT, headers TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    check_name TEXT, url TEXT, confirmed INTEGER,
    severity TEXT, detail TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    step INTEGER, kind TEXT, data TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS notes (
    key TEXT PRIMARY KEY, value TEXT, ts TEXT
);
"""


class State:
    def __init__(self, path: str, persist_credentials: bool = False):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.path = path
        self.persist_credentials = persist_credentials
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, timeout=10, check_same_thread=False,
                                  isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout = 10000")
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = NORMAL")
        self.db.executescript(SCHEMA)

    @contextmanager
    def transaction(self):
        """Serialize a state transaction; nested calls join the outer scope."""
        with self._lock:
            outer = not self.db.in_transaction
            if outer:
                self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self
                if outer:
                    self.db.commit()
            except Exception:
                if outer:
                    self.db.rollback()
                raise

    # -- sitemap ----------------------------------------------------------- #
    def add_page(self, url, title="", status=0, discovered_from=""):
        with self.transaction():
            self.db.execute(
                "INSERT OR REPLACE INTO pages(url,title,status,discovered_from,ts) VALUES(?,?,?,?,?)",
                (url, title, status, discovered_from, _now()))

    def add_endpoint(self, method, url, params=None, kind="link", source=""):
        with self.transaction():
            self.db.execute(
                "INSERT OR IGNORE INTO endpoints(method,url,params,kind,source,ts) VALUES(?,?,?,?,?,?)",
                (method.upper(), url, json.dumps(params or []), kind, source, _now()))

    # -- identities / sessions -------------------------------------------- #
    def add_identity(self, label, email="", password="", status="new", notes=""):
        # The live session keeps real creds in memory; the DB copy is just a record,
        # so redact it by default to avoid leaving plaintext secrets on disk.
        if not self.persist_credentials:
            password = "<redacted>" if password else ""
        with self.transaction():
            self.db.execute(
                "INSERT OR REPLACE INTO identities(label,email,password,status,notes,ts) VALUES(?,?,?,?,?,?)",
                (label, email, password, status, notes, _now()))

    def set_session(self, label, identity, cookies: dict, headers: dict):
        if not self.persist_credentials:
            cookies = {"_redacted": len(cookies)}
            headers = {"_redacted": len(headers)}
        with self.transaction():
            self.db.execute(
                "INSERT OR REPLACE INTO sessions(label,identity,cookies,headers,ts) VALUES(?,?,?,?,?)",
                (label, identity, json.dumps(cookies), json.dumps(headers), _now()))

    # -- findings ---------------------------------------------------------- #
    def add_finding(self, check_name, url, confirmed, severity="", detail=None):
        with self.transaction():
            self.db.execute(
                "INSERT INTO findings(check_name,url,confirmed,severity,detail,ts) VALUES(?,?,?,?,?,?)",
                (check_name, url, 1 if confirmed else 0, severity, json.dumps(detail or {}), _now()))

    # -- audit log / scratch memory --------------------------------------- #
    def record_event(self, step, kind, data):
        with self.transaction():
            self.db.execute(
                "INSERT INTO events(step,kind,data,ts) VALUES(?,?,?,?)",
                (step, kind, json.dumps(_safe_event_value(data), default=str), _now()))

    def note(self, key, value):
        with self.transaction():
            self.db.execute(
                "INSERT OR REPLACE INTO notes(key,value,ts) VALUES(?,?,?)",
                (key, json.dumps(value, default=str), _now()))

    # -- read helpers ------------------------------------------------------ #
    def counts(self) -> dict:
        with self._lock:
            c = {}
            for t in ("pages", "endpoints", "identities", "findings", "events"):
                c[t] = self.db.execute(f"SELECT COUNT(*) n FROM {t}").fetchone()["n"]
            c["confirmed_findings"] = self.db.execute(
                "SELECT COUNT(*) n FROM findings WHERE confirmed=1").fetchone()["n"]
            return c

    def identities(self) -> list:
        with self._lock:
            return [dict(r) for r in self.db.execute(
                "SELECT label,email,status,notes FROM identities ORDER BY ts").fetchall()]

    def surface_summary(self, max_items: int = 40) -> str:
        """A compact, token-cheap view of the attack surface for the LLM prompt."""
        with self._lock:
            lines = []
            pages = self.db.execute(
                "SELECT url,status FROM pages ORDER BY ts LIMIT ?", (max_items,)).fetchall()
            lines.append(f"PAGES ({len(pages)} shown):")
            for p in pages:
                lines.append(f"  [{p['status']}] {p['url']}")
            eps = self.db.execute(
                "SELECT method,url,params,kind FROM endpoints ORDER BY ts LIMIT ?", (max_items,)).fetchall()
            lines.append(f"ENDPOINTS ({len(eps)} shown):")
            for e in eps:
                params = ",".join(json.loads(e["params"])) or "-"
                lines.append(f"  {e['method']} {e['url']}  params[{params}]  ({e['kind']})")
            ids = self.identities()
            lines.append(f"IDENTITIES: {', '.join(i['label']+'('+i['status']+')' for i in ids) or 'none yet'}")
            fs = self.db.execute(
                "SELECT check_name,url,confirmed,severity FROM findings ORDER BY ts").fetchall()
            lines.append(f"FINDINGS: {len(fs)} total, "
                         f"{sum(f['confirmed'] for f in fs)} confirmed")
            for f in fs:
                mark = "CONFIRMED" if f["confirmed"] else "unconfirmed"
                lines.append(f"  [{mark}] {f['check_name']} {f['severity']} {f['url']}")
            return "\n".join(lines)

    def close(self):
        with self._lock:
            self.db.close()
