"""SQLite persistence for pentest/redteam engagements.

pentest-ctf uses JSON/in-memory (unchanged — this module is not loaded for CTF).

Each op lives at OPS_DIR/<op_name>/engagement.db.  The store is opened once per
session and closed on shutdown.  All writes use WAL mode and a 5-second busy
timeout so concurrent TUI + daemon access degrades gracefully.

Op lifecycle:
  - open_or_create(name, target, persona) → (EngagementStore, is_new, review_mode)
  - review_mode=True when the engagement was previously ended; callers treat it
    as read-only and do not start new runs.
  - end_engagement() marks status="ended" — next open is review_mode.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from core.paths import OPS_DIR

log = logging.getLogger(__name__)

# Migration columns: (table, col_name, col_def) — added if missing on open
_MIGRATIONS: list[tuple[str, str, str]] = [
    ("analyst_cycles", "frontier_level", "TEXT NOT NULL DEFAULT ''"),
    ("analyst_cycles", "summary",        "TEXT NOT NULL DEFAULT ''"),
    ("analyst_cycles", "hypothesis",     "TEXT NOT NULL DEFAULT ''"),
    ("analyst_cycles", "next_steps_json","TEXT NOT NULL DEFAULT '[]'"),
    ("analyst_cycles", "op_picture",     "TEXT NOT NULL DEFAULT ''"),
    ("analyst_cycles", "advisory",       "TEXT NOT NULL DEFAULT ''"),
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_store_call(
    store: "EngagementStore | None",
    method: str,
    *args: Any,
    warn_cb: Callable[[str], None] | None = None,
    **kwargs: Any,
) -> bool:
    """Call a store method with one retry. Returns True on success.

    On permanent failure: logs a warning and optionally notifies the operator
    via warn_cb. Never raises — the engagement continues with in-memory state.
    """
    if store is None:
        return False
    fn = getattr(store, method)
    for attempt in range(2):
        try:
            fn(*args, **kwargs)
            return True
        except Exception as exc:
            if attempt == 0:
                continue
            obj_id = getattr(args[0], "id", args[0]) if args else "?"
            msg = f"DB persist failed ({method}, id={obj_id}): {exc}"
            log.warning(msg)
            if warn_cb:
                warn_cb(msg)
    return False


def _op_db_path(op_name: str) -> Path:
    d = OPS_DIR / op_name
    d.mkdir(parents=True, exist_ok=True)
    return d / "engagement.db"


class EngagementStore:
    def __init__(self, db_path: Path, engagement_id: str) -> None:
        self._db_path = db_path
        self.engagement_id = engagement_id
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.row_factory = sqlite3.Row

    # ── Schema ────────────────────────────────────────────────────────────────

    @staticmethod
    def _init_schema(conn: sqlite3.Connection) -> None:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS engagements (
                id          TEXT PRIMARY KEY,
                name        TEXT NOT NULL,
                target      TEXT NOT NULL DEFAULT '',
                persona     TEXT NOT NULL DEFAULT 'pentest',
                status      TEXT NOT NULL DEFAULT 'running',
                objective   TEXT NOT NULL DEFAULT '',
                created_at  TEXT NOT NULL,
                ended_at    TEXT
            );
            CREATE TABLE IF NOT EXISTS findings (
                id              TEXT PRIMARY KEY,
                engagement_id   TEXT NOT NULL,
                json            TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS identities (
                id              TEXT PRIMARY KEY,
                engagement_id   TEXT NOT NULL,
                json            TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS credentials (
                id              TEXT PRIMARY KEY,
                engagement_id   TEXT NOT NULL,
                json            TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS surfaces (
                id              TEXT PRIMARY KEY,
                engagement_id   TEXT NOT NULL,
                json            TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS facts (
                id              TEXT PRIMARY KEY,
                engagement_id   TEXT NOT NULL,
                json            TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS leads (
                id              TEXT PRIMARY KEY,
                engagement_id   TEXT NOT NULL,
                json            TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runs (
                id              TEXT PRIMARY KEY,
                engagement_id   TEXT NOT NULL,
                agent           TEXT NOT NULL DEFAULT '',
                status          TEXT NOT NULL DEFAULT 'running',
                summary         TEXT NOT NULL DEFAULT '',
                created_at      TEXT NOT NULL,
                ended_at        TEXT
            );
            CREATE TABLE IF NOT EXISTS token_usage (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                engagement_id   TEXT NOT NULL,
                run_id          TEXT NOT NULL DEFAULT '',
                input_tokens    INTEGER NOT NULL DEFAULT 0,
                output_tokens   INTEGER NOT NULL DEFAULT 0,
                cache_read      INTEGER NOT NULL DEFAULT 0,
                cache_write     INTEGER NOT NULL DEFAULT 0,
                cost_usd        REAL NOT NULL DEFAULT 0.0,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS analyst_cycles (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                engagement_id   TEXT NOT NULL,
                run_id          TEXT NOT NULL DEFAULT '',
                notes           TEXT NOT NULL DEFAULT '',
                frontier_level  TEXT NOT NULL DEFAULT '',
                summary         TEXT NOT NULL DEFAULT '',
                hypothesis      TEXT NOT NULL DEFAULT '',
                next_steps_json TEXT NOT NULL DEFAULT '[]',
                op_picture      TEXT NOT NULL DEFAULT '',
                advisory        TEXT NOT NULL DEFAULT '',
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS iocs (
                id              TEXT PRIMARY KEY,
                engagement_id   TEXT NOT NULL,
                json            TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS achievements (
                id              TEXT PRIMARY KEY,
                engagement_id   TEXT NOT NULL,
                json            TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS activity_log (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                engagement_id   TEXT NOT NULL,
                ts              TEXT NOT NULL,
                message         TEXT NOT NULL,
                notable         INTEGER NOT NULL DEFAULT 0,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS hosts (
                ip              TEXT NOT NULL,
                engagement_id   TEXT NOT NULL,
                hostname        TEXT NOT NULL DEFAULT '',
                os              TEXT NOT NULL DEFAULT '',
                open_ports_json TEXT NOT NULL DEFAULT '[]',
                notes           TEXT NOT NULL DEFAULT '',
                updated_at      TEXT NOT NULL,
                PRIMARY KEY (ip, engagement_id)
            );
            CREATE TABLE IF NOT EXISTS beacons (
                beacon_id       TEXT NOT NULL,
                engagement_id   TEXT NOT NULL,
                host            TEXT NOT NULL DEFAULT '',
                ip              TEXT NOT NULL DEFAULT '',
                user_ctx        TEXT NOT NULL DEFAULT '',
                arch            TEXT NOT NULL DEFAULT '',
                os              TEXT NOT NULL DEFAULT '',
                c2_type         TEXT NOT NULL DEFAULT 'unknown',
                notes           TEXT NOT NULL DEFAULT '',
                first_seen      TEXT NOT NULL,
                last_seen       TEXT NOT NULL,
                PRIMARY KEY (beacon_id, engagement_id)
            );
            CREATE TABLE IF NOT EXISTS auth_attempts (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                engagement_id   TEXT NOT NULL,
                service         TEXT NOT NULL DEFAULT '',
                host            TEXT NOT NULL DEFAULT '',
                port            INTEGER,
                username        TEXT NOT NULL DEFAULT '',
                secret_masked   TEXT NOT NULL DEFAULT '',
                result          TEXT NOT NULL DEFAULT 'fail',
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS activity_records (
                activity_id     TEXT NOT NULL,
                engagement_id   TEXT NOT NULL,
                beacon_id       TEXT NOT NULL DEFAULT '',
                timestamp       TEXT NOT NULL DEFAULT '',
                ioc_type        TEXT NOT NULL DEFAULT 'unknown',
                execution_context TEXT NOT NULL DEFAULT '',
                execution_host  TEXT NOT NULL DEFAULT '',
                user_context    TEXT NOT NULL DEFAULT '',
                command_action  TEXT NOT NULL DEFAULT '',
                result          TEXT NOT NULL DEFAULT '',
                observable_artifacts TEXT NOT NULL DEFAULT '',
                created_at      TEXT NOT NULL,
                PRIMARY KEY (activity_id, engagement_id)
            );
            CREATE TABLE IF NOT EXISTS log_cursors (
                file_path       TEXT NOT NULL,
                engagement_id   TEXT NOT NULL,
                byte_offset     INTEGER NOT NULL DEFAULT 0,
                updated_at      TEXT NOT NULL,
                PRIMARY KEY (file_path, engagement_id)
            );
            CREATE TABLE IF NOT EXISTS analyst_state (
                engagement_id   TEXT PRIMARY KEY,
                frontier        TEXT NOT NULL DEFAULT 'recon',
                op_picture      TEXT NOT NULL DEFAULT '',
                advisory        TEXT NOT NULL DEFAULT '',
                opsec_level     TEXT NOT NULL DEFAULT 'low',
                updated_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS chat_history (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                engagement_id   TEXT NOT NULL,
                role            TEXT NOT NULL,
                content         TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS c2_state (
                engagement_id   TEXT NOT NULL,
                backend         TEXT NOT NULL,
                session_id      TEXT NOT NULL DEFAULT '',
                agent_index_json TEXT NOT NULL DEFAULT '{}',
                agent_done_json TEXT NOT NULL DEFAULT '[]',
                updated_at      TEXT NOT NULL,
                PRIMARY KEY (engagement_id, backend)
            );
            CREATE TABLE IF NOT EXISTS persistence (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                engagement_id   TEXT NOT NULL,
                kind            TEXT NOT NULL DEFAULT 'other',
                host            TEXT NOT NULL DEFAULT '',
                detail          TEXT NOT NULL DEFAULT '',
                cleanup         TEXT NOT NULL DEFAULT '',
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS log_chunks (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                engagement_id   TEXT NOT NULL,
                ts              TEXT NOT NULL,
                command         TEXT NOT NULL DEFAULT '',
                output          TEXT NOT NULL DEFAULT '',
                context         TEXT NOT NULL DEFAULT '',
                remote_user     TEXT,
                remote_host     TEXT,
                remote_privs    TEXT,
                created_at      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS hypotheses (
                id              TEXT PRIMARY KEY,
                engagement_id   TEXT NOT NULL,
                json            TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );
        """)
        conn.commit()

    @staticmethod
    def _migrate_schema(conn: sqlite3.Connection) -> None:
        """Add new columns to existing tables without breaking existing DBs."""
        existing: dict[str, set[str]] = {}
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
            tbl = row[0]
            cols = {r[1] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
            existing[tbl] = cols
        for table, col, col_def in _MIGRATIONS:
            if table in existing and col not in existing[table]:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")
        conn.commit()

    # ── Factory ───────────────────────────────────────────────────────────────

    @classmethod
    def open_or_create(
        cls,
        op_name: str,
        target: str = "",
        persona: str = "pentest",
        objective: str = "",
    ) -> tuple["EngagementStore", bool, bool]:
        """Open or create an engagement DB for op_name.

        Returns (store, is_new, review_mode).
        review_mode=True when the engagement was previously ended.
        """
        db_path = _op_db_path(op_name)
        is_new = not db_path.exists()

        conn = sqlite3.connect(str(db_path), check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.row_factory = sqlite3.Row
        cls._init_schema(conn)
        cls._migrate_schema(conn)

        row = conn.execute(
            "SELECT id, status FROM engagements WHERE name = ? ORDER BY created_at DESC LIMIT 1",
            (op_name,),
        ).fetchone()

        if row is None:
            engagement_id = str(uuid.uuid4())[:12]
            conn.execute(
                "INSERT INTO engagements (id, name, target, persona, status, objective, created_at)"
                " VALUES (?, ?, ?, ?, 'running', ?, ?)",
                (engagement_id, op_name, target, persona, objective, _now()),
            )
            conn.commit()
            review_mode = False
            is_new = True
        else:
            engagement_id = row["id"]
            review_mode = row["status"] == "ended"
            is_new = False

        store = cls.__new__(cls)
        store._db_path = db_path
        store.engagement_id = engagement_id
        store._conn = conn
        return store, is_new, review_mode

    # ── Writes ────────────────────────────────────────────────────────────────

    def upsert_finding(self, finding) -> None:
        """Insert or replace a Finding (by id)."""
        self._conn.execute(
            "INSERT OR REPLACE INTO findings (id, engagement_id, json, created_at)"
            " VALUES (?, ?, ?, ?)",
            (finding.id, self.engagement_id, finding.model_dump_json(), _now()),
        )
        self._conn.commit()

    def upsert_identity(self, ident) -> None:
        """Insert or replace an Identity (by id). Stores full secret for ops reuse."""
        self._conn.execute(
            "INSERT OR REPLACE INTO identities (id, engagement_id, json, created_at)"
            " VALUES (?, ?, ?, ?)",
            (ident.id, self.engagement_id, ident.model_dump_json(), _now()),
        )
        self._conn.commit()

    def delete_identity(self, identity_id: str) -> None:
        """Remove an identity record (used after merge)."""
        self._conn.execute(
            "DELETE FROM identities WHERE id = ? AND engagement_id = ?",
            (identity_id, self.engagement_id),
        )
        self._conn.commit()

    # Backward-compat alias
    upsert_credential = upsert_identity

    def upsert_surface(self, surface) -> None:
        """Insert or replace a Surface (by id)."""
        self._conn.execute(
            "INSERT OR REPLACE INTO surfaces (id, engagement_id, json, created_at)"
            " VALUES (?, ?, ?, ?)",
            (surface.id, self.engagement_id, surface.model_dump_json(), _now()),
        )
        self._conn.commit()

    def upsert_fact(self, fact) -> None:
        """Insert or replace an OperationalFact (by id)."""
        self._conn.execute(
            "INSERT OR REPLACE INTO facts (id, engagement_id, json, created_at)"
            " VALUES (?, ?, ?, ?)",
            (fact.id, self.engagement_id, fact.model_dump_json(), _now()),
        )
        self._conn.commit()

    def upsert_hypothesis(self, hypothesis) -> None:
        """Insert or replace a Hypothesis (by id)."""
        self._conn.execute(
            "INSERT OR REPLACE INTO hypotheses (id, engagement_id, json, created_at)"
            " VALUES (?, ?, ?, ?)",
            (hypothesis.id, self.engagement_id, hypothesis.model_dump_json(), _now()),
        )
        self._conn.commit()

    def add_token_usage(
        self,
        run_id: str,
        input_tokens: int,
        output_tokens: int,
        cache_read: int = 0,
        cache_write: int = 0,
        cost_usd: float = 0.0,
    ) -> None:
        self._conn.execute(
            "INSERT INTO token_usage"
            " (engagement_id, run_id, input_tokens, output_tokens, cache_read, cache_write, cost_usd, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (self.engagement_id, run_id, input_tokens, output_tokens,
             cache_read, cache_write, cost_usd, _now()),
        )
        self._conn.commit()

    def upsert_ioc(self, ioc) -> None:
        """Insert or replace an IOC (by id)."""
        self._conn.execute(
            "INSERT OR REPLACE INTO iocs (id, engagement_id, json, created_at)"
            " VALUES (?, ?, ?, ?)",
            (ioc.id, self.engagement_id, ioc.model_dump_json(), _now()),
        )
        self._conn.commit()

    def load_iocs(self) -> list:
        from core.models import IOC
        rows = self._conn.execute(
            "SELECT json FROM iocs WHERE engagement_id = ? ORDER BY created_at",
            (self.engagement_id,),
        ).fetchall()
        return [IOC.model_validate_json(r["json"]) for r in rows]

    def upsert_achievement(self, achievement) -> None:
        """Insert or replace an Achievement (by id)."""
        self._conn.execute(
            "INSERT OR REPLACE INTO achievements (id, engagement_id, json, created_at)"
            " VALUES (?, ?, ?, ?)",
            (achievement.id, self.engagement_id, achievement.model_dump_json(), _now()),
        )
        self._conn.commit()

    def load_achievements(self) -> list:
        from core.models import Achievement
        rows = self._conn.execute(
            "SELECT json FROM achievements WHERE engagement_id = ? ORDER BY created_at",
            (self.engagement_id,),
        ).fetchall()
        return [Achievement.model_validate_json(r["json"]) for r in rows]

    def add_activity(self, ts: str, message: str, notable: bool = False) -> int:
        cur = self._conn.execute(
            "INSERT INTO activity_log (engagement_id, ts, message, notable, created_at) VALUES (?, ?, ?, ?, ?)",
            (self.engagement_id, ts, message, int(notable), _now()),
        )
        self._conn.commit()
        return cur.lastrowid

    def max_activity_id(self) -> int:
        row = self._conn.execute(
            "SELECT MAX(id) as m FROM activity_log WHERE engagement_id = ?",
            (self.engagement_id,),
        ).fetchone()
        return (row["m"] or 0) if row else 0

    def get_activity_log(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT ts, message, notable FROM activity_log WHERE engagement_id = ? ORDER BY id",
            (self.engagement_id,),
        ).fetchall()
        return [{"ts": r["ts"], "message": r["message"], "notable": bool(r["notable"])} for r in rows]

    def end_engagement(self) -> None:
        """Mark the engagement ended — next open will be review_mode."""
        self._conn.execute(
            "UPDATE engagements SET status = 'ended', ended_at = ? WHERE id = ?",
            (_now(), self.engagement_id),
        )
        self._conn.commit()

    # ── Reads ─────────────────────────────────────────────────────────────────

    def load_engagement_meta(self) -> dict:
        row = self._conn.execute(
            "SELECT * FROM engagements WHERE id = ?", (self.engagement_id,)
        ).fetchone()
        return dict(row) if row else {}

    def load_findings(self) -> list:
        from core.models import Finding
        rows = self._conn.execute(
            "SELECT json FROM findings WHERE engagement_id = ? ORDER BY created_at",
            (self.engagement_id,),
        ).fetchall()
        return [Finding.model_validate_json(r["json"]) for r in rows]

    def load_identities(self) -> list:
        from core.engagement_state import Identity
        rows = self._conn.execute(
            "SELECT json FROM identities WHERE engagement_id = ? ORDER BY created_at",
            (self.engagement_id,),
        ).fetchall()
        result = [Identity.model_validate_json(r["json"]) for r in rows]
        # Migrate old credentials table if identities is empty but credentials has data
        if not result:
            old_rows = self._conn.execute(
                "SELECT json FROM credentials WHERE engagement_id = ? ORDER BY created_at",
                (self.engagement_id,),
            ).fetchall()
            for r in old_rows:
                try:
                    d = json.loads(r["json"])
                    # Reshape old Credential fields to Identity
                    secret_val = d.get("secret", "")
                    secret_hash = ""
                    cred_type = d.get("cred_type", "password")
                    if cred_type == "hash":
                        secret_hash = secret_val
                        secret_val = d.get("cleartext", "") or ""
                    location = d.get("location", "")
                    locations = [location] if location else []
                    for loc in d.get("used_at", []):
                        if loc and loc not in locations:
                            locations.append(loc)
                    ident = Identity(
                        id=d.get("id", str(uuid.uuid4())[:8]),
                        username=d.get("username"),
                        service=d.get("service", ""),
                        secret=secret_val,
                        secret_hash=secret_hash,
                        secret_masked=d.get("secret_masked", ""),
                        secret_format=d.get("secret_format", ""),
                        secret_type=cred_type,
                        locations=locations,
                        port=d.get("port"),
                        source_agent=d.get("source_agent", ""),
                        verified=d.get("verified", False),
                    )
                    result.append(ident)
                    self.upsert_identity(ident)
                except Exception:
                    pass
        return result

    # Backward-compat alias
    load_credentials = load_identities

    def load_surfaces(self) -> list:
        from core.models import Surface
        rows = self._conn.execute(
            "SELECT json FROM surfaces WHERE engagement_id = ? ORDER BY created_at",
            (self.engagement_id,),
        ).fetchall()
        return [Surface.model_validate_json(r["json"]) for r in rows]

    def load_facts(self) -> list:
        from core.models import OperationalFact
        rows = self._conn.execute(
            "SELECT json FROM facts WHERE engagement_id = ? ORDER BY created_at",
            (self.engagement_id,),
        ).fetchall()
        return [OperationalFact.model_validate_json(r["json"]) for r in rows]

    def load_hypotheses(self) -> list:
        from core.models import Hypothesis
        rows = self._conn.execute(
            "SELECT json FROM hypotheses WHERE engagement_id = ? ORDER BY created_at",
            (self.engagement_id,),
        ).fetchall()
        return [Hypothesis.model_validate_json(r["json"]) for r in rows]

    def token_usage_totals(self) -> dict:
        row = self._conn.execute(
            "SELECT SUM(input_tokens) as inp, SUM(output_tokens) as out,"
            "       SUM(cache_read) as cr, SUM(cache_write) as cw, SUM(cost_usd) as cost"
            " FROM token_usage WHERE engagement_id = ?",
            (self.engagement_id,),
        ).fetchone()
        if not row or row["inp"] is None:
            return {"input_tokens": 0, "output_tokens": 0, "cache_read": 0,
                    "cache_write": 0, "cost_usd": 0.0}
        return {
            "input_tokens": row["inp"], "output_tokens": row["out"],
            "cache_read": row["cr"], "cache_write": row["cw"],
            "cost_usd": row["cost"],
        }

    # ── Analyst helpers (flat-kwarg shortcuts for analyst DB writes) ──────────

    def add_finding_from_analyst(
        self, severity: str, title: str, description: str,
        target: str = "", evidence: str = "", technique: str = "",
    ) -> None:
        import hashlib
        from core.models import Finding
        # Deterministic ID from title+target so the same finding upserts
        # instead of creating duplicates across analyst cycles.
        stable_id = hashlib.sha256(
            f"{title.lower().strip()}|{target.lower().strip()}".encode()
        ).hexdigest()[:8]
        f = Finding(
            id=stable_id,
            type="vuln",
            severity=severity,
            title=title,
            description=description,
            target=target,
            evidence={"raw": evidence} if evidence else {},
        )
        if technique:
            f.type = technique
        self.upsert_finding(f)

    def add_identity_from_analyst(
        self, username: str = "", secret: str = "",
        secret_type: str = "password", secret_format: str = "",
        secret_hash: str = "", realm: str = "",
        location: str = "", service: str = "",
        source_host: str = "", added_by: str = "analyst",
        notes: str = "", verified: bool = False,
    ) -> None:
        from core.engagement_state import Identity
        from core.utils import mask_secret
        display_secret = secret or secret_hash
        ident = Identity(
            username=username or None,
            realm=realm,
            service=service,
            secret=secret,
            secret_hash=secret_hash,
            secret_masked=mask_secret(display_secret) if display_secret else "",
            secret_format=secret_format,
            secret_type=secret_type,
            locations=[location] if location else [],
            source_agent=added_by,
            notes=notes,
            verified=verified,
        )
        self.upsert_identity(ident)

    # Backward-compat alias
    add_credential_from_analyst = add_identity_from_analyst

    def add_lead_from_analyst(
        self, description: str, reach_level: str = "vuln",
        prior: float = 0.5, cost: str = "medium",
        target: str = "", technique: str = "",
        command: str = "", rationale: str = "",
        opsec: str = "medium", insight: str = "routine",
        notes: str = "", intent: str = "",
    ) -> None:
        import hashlib, json as _json
        from core.leads import Lead

        # Intent-based dedup: if an open lead with the same intent exists, update it
        if intent:
            rows = self._conn.execute(
                "SELECT id, json FROM leads WHERE engagement_id = ?",
                (self.engagement_id,),
            ).fetchall()
            for row in rows:
                existing = _json.loads(row["json"])
                if existing.get("intent") == intent and existing.get("status") in ("open", "active", "advancing"):
                    existing["description"] = description
                    if command:
                        existing["command"] = command
                    if rationale:
                        existing["rationale"] = rationale
                    if prior:
                        existing["prior"] = prior
                    self._conn.execute(
                        "UPDATE leads SET json = ? WHERE id = ? AND engagement_id = ?",
                        (_json.dumps(existing), row["id"], self.engagement_id),
                    )
                    self._conn.commit()
                    return

        stable_id = hashlib.sha256(
            f"{(intent or description).lower().strip()}|{target.lower().strip()}".encode()
        ).hexdigest()[:8]
        lead = Lead(
            id=stable_id,
            kind=technique or "vuln",
            intent=intent,
            description=description,
            technique=technique,
            target=target,
            reach_level=reach_level,
            prior=prior,
            cost=cost,
            command=command,
            rationale=rationale,
            opsec=opsec,
            insight=insight,
            status="open",
            created_by="analyst",
            notes=notes,
            detection_risk=opsec,
        )
        self._conn.execute(
            "INSERT OR REPLACE INTO leads (id, engagement_id, json, created_at)"
            " VALUES (?, ?, ?, ?)",
            (lead.id, self.engagement_id, lead.model_dump_json(), _now()),
        )
        self._conn.commit()

    def update_lead_status(self, lead_id: str, status: str, reason: str = "") -> bool:
        from core.leads import Lead
        row = self._conn.execute(
            "SELECT json FROM leads WHERE id = ? AND engagement_id = ?",
            (lead_id, self.engagement_id),
        ).fetchone()
        if not row:
            return False
        lead = Lead.model_validate_json(row["json"])
        lead.status = status
        if reason:
            lead.notes = (lead.notes + f"\nstatus_reason:{reason}").strip()
        self._conn.execute(
            "UPDATE leads SET json = ? WHERE id = ? AND engagement_id = ?",
            (lead.model_dump_json(), lead_id, self.engagement_id),
        )
        self._conn.commit()
        return True

    def load_leads(self) -> list[dict]:
        from core.leads import Lead
        rows = self._conn.execute(
            "SELECT json FROM leads WHERE engagement_id = ? ORDER BY created_at",
            (self.engagement_id,),
        ).fetchall()
        return [Lead.model_validate_json(r["json"]).model_dump() for r in rows]

    def add_fact(self, statement: str, evidence: str = "", scope: str = "",
                 topic: str = "", status: str = "active") -> None:
        from core.models import OperationalFact
        import hashlib
        if topic:
            stable_id = hashlib.sha256(
                f"fact|{topic.lower().strip()}".encode()
            ).hexdigest()[:8]
        else:
            stable_id = str(__import__("uuid").uuid4())[:8]
        self.upsert_fact(OperationalFact(
            id=stable_id, kind="target", topic=topic, statement=statement,
            evidence=evidence, scope=scope, status=status,
        ))

    def add_analyst_cycle(
        self, frontier_level: str = "", summary: str = "",
        hypothesis: str = "", next_steps: list | None = None,
        op_picture: str = "", advisory: str = "",
    ) -> None:
        self._conn.execute(
            "INSERT INTO analyst_cycles"
            " (engagement_id, frontier_level, summary, hypothesis, next_steps_json,"
            "  op_picture, advisory, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (self.engagement_id, frontier_level, summary, hypothesis,
             json.dumps(next_steps or []), op_picture, advisory, _now()),
        )
        self._conn.commit()

    # ── Hosts ──────────────────────────────────────────────────────────────────

    def upsert_host(
        self, ip: str, hostname: str = "", os: str = "",
        notes: str = "", open_ports: list | None = None,
    ) -> None:
        ports_json = json.dumps(open_ports) if open_ports else None
        self._conn.execute(
            "INSERT INTO hosts (ip, engagement_id, hostname, os, open_ports_json, notes, updated_at)"
            " VALUES (?, ?, ?, ?, COALESCE(?, '[]'), ?, ?)"
            " ON CONFLICT(ip, engagement_id) DO UPDATE SET"
            "  hostname  = COALESCE(NULLIF(excluded.hostname, ''), hosts.hostname),"
            "  os        = COALESCE(NULLIF(excluded.os, ''), hosts.os),"
            "  open_ports_json = CASE WHEN excluded.open_ports_json != '[]'"
            "                    THEN excluded.open_ports_json ELSE hosts.open_ports_json END,"
            "  notes     = COALESCE(NULLIF(excluded.notes, ''), hosts.notes),"
            "  updated_at = excluded.updated_at",
            (ip, self.engagement_id, hostname, os,
             ports_json, notes, _now()),
        )
        self._conn.commit()

    def load_hosts(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT ip, hostname, os, open_ports_json, notes FROM hosts"
            " WHERE engagement_id = ? ORDER BY updated_at",
            (self.engagement_id,),
        ).fetchall()
        return [{
            "ip": r["ip"], "hostname": r["hostname"], "os": r["os"],
            "open_ports": json.loads(r["open_ports_json"] or "[]"),
            "notes": r["notes"],
        } for r in rows]

    # ── Beacons ────────────────────────────────────────────────────────────────

    def upsert_beacon(
        self, beacon_id: str, host: str = "", ip: str = "",
        user: str = "", arch: str = "", os: str = "",
        c2_type: str = "unknown", notes: str = "",
    ) -> None:
        now = _now()
        self._conn.execute(
            "INSERT INTO beacons"
            " (beacon_id, engagement_id, host, ip, user_ctx, arch, os, c2_type, notes, first_seen, last_seen)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(beacon_id, engagement_id) DO UPDATE SET"
            "  host=excluded.host, ip=excluded.ip, user_ctx=excluded.user_ctx,"
            "  arch=excluded.arch, os=excluded.os, c2_type=excluded.c2_type,"
            "  notes=excluded.notes, last_seen=excluded.last_seen",
            (beacon_id, self.engagement_id, host, ip, user, arch, os, c2_type, notes, now, now),
        )
        self._conn.commit()

    def load_beacons(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT beacon_id, host, ip, user_ctx, arch, os, c2_type, notes, first_seen, last_seen"
            " FROM beacons WHERE engagement_id = ? ORDER BY first_seen",
            (self.engagement_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Auth attempts ──────────────────────────────────────────────────────────

    def add_auth_attempt(
        self, service: str, host: str, result: str,
        port: int | None = None, username: str = "", secret_masked: str = "",
    ) -> None:
        self._conn.execute(
            "INSERT INTO auth_attempts"
            " (engagement_id, service, host, port, username, secret_masked, result, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (self.engagement_id, service, host, port, username, secret_masked, result, _now()),
        )
        self._conn.commit()

    def load_auth_attempts(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT service, host, port, username, secret_masked, result, created_at"
            " FROM auth_attempts WHERE engagement_id = ? ORDER BY id",
            (self.engagement_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Activity records (analyst-extracted) ──────────────────────────────────

    def add_activity_record(
        self, activity_id: str, beacon_id: str = "",
        timestamp: str = "", ioc_type: str = "unknown",
        execution_context: str = "", execution_host: str = "",
        user_context: str = "", command_action: str = "",
        result: str = "", observable_artifacts: str = "",
    ) -> None:
        self._conn.execute(
            "INSERT OR IGNORE INTO activity_records"
            " (activity_id, engagement_id, beacon_id, timestamp, ioc_type,"
            "  execution_context, execution_host, user_context, command_action,"
            "  result, observable_artifacts, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (activity_id, self.engagement_id, beacon_id, timestamp, ioc_type,
             execution_context, execution_host, user_context, command_action,
             result, observable_artifacts, _now()),
        )
        self._conn.commit()

    # ── Log cursors ────────────────────────────────────────────────────────────

    def set_log_cursor(self, file_path: str, offset: int) -> None:
        self._conn.execute(
            "INSERT INTO log_cursors (file_path, engagement_id, byte_offset, updated_at)"
            " VALUES (?, ?, ?, ?)"
            " ON CONFLICT(file_path, engagement_id) DO UPDATE SET"
            "  byte_offset=excluded.byte_offset, updated_at=excluded.updated_at",
            (file_path, self.engagement_id, offset, _now()),
        )
        self._conn.commit()

    def load_log_cursors(self) -> dict[str, int]:
        rows = self._conn.execute(
            "SELECT file_path, byte_offset FROM log_cursors WHERE engagement_id = ?",
            (self.engagement_id,),
        ).fetchall()
        return {r["file_path"]: r["byte_offset"] for r in rows}

    # ── Log chunks ─────────────────────────────────────────────────────────────

    def add_chunks(self, chunks: list[dict]) -> int:
        """Bulk insert parsed log chunks. Returns total rows written."""
        now = _now()
        self._conn.executemany(
            """INSERT INTO log_chunks
               (engagement_id, ts, command, output, context,
                remote_user, remote_host, remote_privs, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [(self.engagement_id, c["timestamp"], c["command"],
              c.get("output", ""), c.get("context", ""),
              c.get("remote_user"), c.get("remote_host"),
              c.get("remote_privs"), now) for c in chunks],
        )
        self._conn.commit()
        return len(chunks)

    # ── Analyst state ──────────────────────────────────────────────────────────

    def upsert_analyst_state(
        self, frontier: str = "recon", op_picture: str = "",
        advisory: str = "", opsec_level: str = "low",
    ) -> None:
        self._conn.execute(
            "INSERT INTO analyst_state (engagement_id, frontier, op_picture, advisory, opsec_level, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(engagement_id) DO UPDATE SET"
            "  frontier=excluded.frontier, op_picture=excluded.op_picture,"
            "  advisory=excluded.advisory, opsec_level=excluded.opsec_level,"
            "  updated_at=excluded.updated_at",
            (self.engagement_id, frontier, op_picture, advisory, opsec_level, _now()),
        )
        self._conn.commit()

    def get_analyst_state(self) -> dict | None:
        row = self._conn.execute(
            "SELECT frontier, op_picture, advisory, opsec_level, updated_at"
            " FROM analyst_state WHERE engagement_id = ?",
            (self.engagement_id,),
        ).fetchone()
        return dict(row) if row else None

    # ── Chat history ───────────────────────────────────────────────────────────

    def add_chat_message(self, role: str, content: str) -> None:
        self._conn.execute(
            "INSERT INTO chat_history (engagement_id, role, content, created_at)"
            " VALUES (?, ?, ?, ?)",
            (self.engagement_id, role, content, _now()),
        )
        self._conn.commit()

    def load_chat_history(self, limit: int = 20) -> list[dict]:
        rows = self._conn.execute(
            "SELECT role, content FROM chat_history WHERE engagement_id = ?"
            " ORDER BY id DESC LIMIT ?",
            (self.engagement_id, limit),
        ).fetchall()
        return [{"role": r["role"], "content": r["content"]} for r in reversed(rows)]

    def clear_chat_history(self) -> None:
        self._conn.execute(
            "DELETE FROM chat_history WHERE engagement_id = ?", (self.engagement_id,)
        )
        self._conn.commit()

    # ── C2 state ───────────────────────────────────────────────────────────────

    def upsert_c2_state(
        self, backend: str, session_id: str = "",
        agent_index: dict | None = None, agent_done: list | None = None,
    ) -> None:
        self._conn.execute(
            "INSERT INTO c2_state"
            " (engagement_id, backend, session_id, agent_index_json, agent_done_json, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(engagement_id, backend) DO UPDATE SET"
            "  session_id=excluded.session_id, agent_index_json=excluded.agent_index_json,"
            "  agent_done_json=excluded.agent_done_json, updated_at=excluded.updated_at",
            (self.engagement_id, backend, session_id,
             json.dumps(agent_index or {}), json.dumps(agent_done or []), _now()),
        )
        self._conn.commit()

    def get_c2_state(self, backend: str) -> dict | None:
        row = self._conn.execute(
            "SELECT session_id, agent_index_json, agent_done_json FROM c2_state"
            " WHERE engagement_id = ? AND backend = ?",
            (self.engagement_id, backend),
        ).fetchone()
        if not row:
            return None
        return {
            "session_id": row["session_id"],
            "agent_index": json.loads(row["agent_index_json"] or "{}"),
            "agent_done": json.loads(row["agent_done_json"] or "[]"),
        }

    # ── Persistence ────────────────────────────────────────────────────────────

    def add_persistence(
        self, kind: str = "other", host: str = "",
        detail: str = "", cleanup: str = "",
    ) -> None:
        self._conn.execute(
            "INSERT INTO persistence (engagement_id, kind, host, detail, cleanup, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (self.engagement_id, kind, host, detail, cleanup, _now()),
        )
        self._conn.commit()

    # ── Token totals summary ───────────────────────────────────────────────────

    # ── Notable leads count (for badge) ───────────────────────────────────────

    def count_notable_open_leads(self) -> int:
        """Count open leads with insight=notable (for RPROMPT badge)."""
        rows = self._conn.execute(
            "SELECT json FROM leads WHERE engagement_id = ?", (self.engagement_id,)
        ).fetchall()
        count = 0
        for r in rows:
            try:
                d = json.loads(r["json"])
                status = d.get("status", "open")
                insight = d.get("insight", "")
                # Back-compat: old leads packed insight into notes
                if not insight and "insight:notable" in d.get("notes", ""):
                    insight = "notable"
                if status in ("open", "active", "advancing") and insight == "notable":
                    count += 1
            except Exception:
                pass
        return count

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass
