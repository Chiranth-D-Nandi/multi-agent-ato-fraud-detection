"""Database layer: PostgreSQL 16 (AMP / local Docker) with offline SQLite fallback.

`sql/schema.sql` and `sql/queries/*.sql` are the canonical PostgreSQL 16 contracts.
When Postgres is unreachable in `auto` mode (or `DB_BACKEND=sqlite`), an equivalent
SQLite schema is initialized so tests, benchmarks, and replay builds run 100% offline.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from watchtower.config import QUERIES_DIR, SCHEMA_PATH, Settings, load_settings

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]

SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  event_id        TEXT PRIMARY KEY,
  seed            INTEGER NOT NULL,
  seq             INTEGER NOT NULL,
  ts              TEXT NOT NULL,
  account_id      TEXT NOT NULL,
  event_type      TEXT NOT NULL CHECK (event_type IN (
                    'login_success','login_fail','new_device','password_reset_request',
                    'password_reset_confirm','geo_change','support_contact',
                    'support_verification','small_txn','txn_attempt','payout_attempt')),
  channel         TEXT NOT NULL CHECK (channel IN ('login','device','support','transaction')),
  ip              TEXT,
  device_id       TEXT,
  geo             TEXT,
  amount_usd      REAL,
  payload_text    TEXT,
  is_planted_ato  INTEGER NOT NULL DEFAULT 0,
  planted_group   TEXT,
  benign_group    TEXT,
  UNIQUE (seed, seq)
);
CREATE INDEX IF NOT EXISTS idx_events_acct_ts  ON events (account_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_dev_ts   ON events (device_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_type_ts  ON events (event_type, ts);
CREATE INDEX IF NOT EXISTS idx_events_group    ON events (planted_group, benign_group);

CREATE TABLE IF NOT EXISTS signals (
  signal_id    TEXT PRIMARY KEY,
  memory_id    TEXT NOT NULL,
  datapack     TEXT NOT NULL CHECK (datapack = 'signals'),
  kind         TEXT NOT NULL CHECK (kind IN
                 ('LOGIN_ANOMALY','DEVICE_ANOMALY','GEO_ANOMALY','SUPPORT_RISK','TXN_ANOMALY')),
  event_ids    TEXT NOT NULL,
  ts           TEXT NOT NULL,
  agent        TEXT NOT NULL CHECK (agent IN
                 ('login_agent','device_agent','support_agent','transaction_agent')),
  text         TEXT NOT NULL,
  text_hash    TEXT NOT NULL UNIQUE,
  created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signals_ts ON signals (ts);

CREATE TABLE IF NOT EXISTS patterns (
  pattern_id         TEXT PRIMARY KEY,
  memory_id          TEXT,
  datapack           TEXT NOT NULL DEFAULT 'patterns',
  text               TEXT NOT NULL,
  evidence_event_ids TEXT NOT NULL,
  valid_from         TEXT NOT NULL,
  valid_to           TEXT,
  superseded_by      TEXT REFERENCES patterns (pattern_id),
  revoked_at         TEXT,
  created_by         TEXT NOT NULL,
  created_at         TEXT NOT NULL,
  CHECK (superseded_by IS NULL OR valid_to IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_patterns_live ON patterns (valid_from, valid_to);

CREATE TABLE IF NOT EXISTS lineage (
  lineage_id   INTEGER PRIMARY KEY AUTOINCREMENT,
  ts           TEXT NOT NULL,
  trace_id     TEXT NOT NULL,
  decision_id  TEXT,
  actor        TEXT NOT NULL,
  action       TEXT NOT NULL CHECK (action IN (
                 'memory_add','memory_search','kb_search','sql_query','gate_allow',
                 'gate_deny','promote','supersede','revoke','restore','access_deny',
                 'approve','approve_deny','checkpoint','resume','trace_emit','artifact_put',
                 'feedback_ingest','candidate_propose','candidate_approve','candidate_reject','drift_alert')),
  ref_type     TEXT,
  ref_id       TEXT,
  detail       TEXT NOT NULL DEFAULT '{}',
  outcome      TEXT NOT NULL CHECK (outcome IN ('ok','deny','error'))
);
CREATE INDEX IF NOT EXISTS idx_lineage_trace ON lineage (trace_id, ts);
CREATE INDEX IF NOT EXISTS idx_lineage_dec   ON lineage (decision_id);
CREATE INDEX IF NOT EXISTS idx_lineage_act   ON lineage (action, ts);

CREATE TABLE IF NOT EXISTS revocations (
  revocation_id TEXT PRIMARY KEY,
  pattern_id    TEXT NOT NULL REFERENCES patterns (pattern_id),
  revoked_at    TEXT NOT NULL,
  reason        TEXT NOT NULL,
  actor         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tombstones (
  tombstone_id    TEXT PRIMARY KEY,
  layer           TEXT NOT NULL CHECK (layer IN ('l0','l1')),
  ref_type        TEXT NOT NULL CHECK (ref_type IN ('conversation','signal','pattern','artifact')),
  ref_id          TEXT NOT NULL,
  reason_code     TEXT NOT NULL CHECK (reason_code IN
                    ('DUPLICATE','LOW_RELEVANCE','SUPERSEDED','PRIVACY_FILTER','GATE_DENY','EXPIRED')),
  reason_detail   TEXT,
  content         TEXT NOT NULL,
  created_at      TEXT NOT NULL,
  restored_at     TEXT,
  restored_ref_id TEXT
);

CREATE TABLE IF NOT EXISTS checkpoints (
  run_key    TEXT PRIMARY KEY,
  last_seq   INTEGER NOT NULL,
  state      TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
  approval_id  TEXT PRIMARY KEY,
  trace_id     TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  status       TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired')),
  created_at   TEXT NOT NULL,
  decided_at   TEXT,
  decider      TEXT
);

CREATE TABLE IF NOT EXISTS feedback (
  feedback_id   TEXT PRIMARY KEY,
  decision_id   TEXT,
  event_id      TEXT,
  account_id    TEXT,
  outcome       TEXT NOT NULL CHECK (outcome IN
                  ('confirmed_fraud','confirmed_benign','step_up_success','step_up_fail','unverified')),
  strength      TEXT NOT NULL CHECK (strength IN ('strong','weak')),
  source        TEXT NOT NULL CHECK (source IN ('ground_truth','analyst','subsequent_events')),
  session_k     INTEGER,
  ts            TEXT NOT NULL,
  actor         TEXT NOT NULL,
  notes         TEXT,
  created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feedback_dec ON feedback (decision_id);
CREATE INDEX IF NOT EXISTS idx_feedback_session ON feedback (session_k);

CREATE TABLE IF NOT EXISTS learning_candidates (
  candidate_id       TEXT PRIMARY KEY,
  proposed_by        TEXT NOT NULL,
  kind               TEXT NOT NULL CHECK (kind IN ('NEW_PATTERN','PATTERN_REFINEMENT','KEYWORD_EXTEND')),
  text               TEXT NOT NULL,
  evidence_event_ids TEXT NOT NULL,
  feedback_ids       TEXT NOT NULL,
  status             TEXT NOT NULL CHECK (status IN ('pending','approved','rejected')),
  gate_reason        TEXT,
  approval_id        TEXT,
  pattern_id         TEXT,
  session_k          INTEGER,
  created_at         TEXT NOT NULL,
  decided_at         TEXT
);
CREATE INDEX IF NOT EXISTS idx_lc_status ON learning_candidates (status, session_k);
"""


def parse_iso(ts: str | datetime) -> datetime:
    if isinstance(ts, datetime):
        return ts if ts.tzinfo is not None else ts.replace(tzinfo=UTC)
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def iso_utc(ts: str | datetime | None = None) -> str:
    if ts is None:
        return datetime.now(UTC).isoformat()
    return parse_iso(ts).astimezone(UTC).isoformat()


def _postgres_reachable(dsn: str) -> bool:
    if psycopg is None:
        return False
    try:
        with psycopg.connect(dsn, connect_timeout=1) as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
        return True
    except Exception:
        return False


def load_query_sql(name: str) -> str:
    matches = sorted(QUERIES_DIR.glob(f"{name}*.sql"))
    if not matches:
        raise FileNotFoundError(f"SQL query file not found for prefix {name!r} in {QUERIES_DIR}")
    return matches[0].read_text(encoding="utf-8")


class Database:
    """Thin abstraction supporting PostgreSQL 16 and offline SQLite."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or load_settings()
        backend = self.settings.db_backend
        if backend == "auto":
            self.backend = "postgres" if _postgres_reachable(self.settings.effective_dsn) else "sqlite"
        elif backend in ("postgres", "sqlite"):
            self.backend = backend
        else:
            raise ValueError(f"Unsupported DB_BACKEND: {backend!r}")

        self._sqlite_conn: sqlite3.Connection | None = None
        if self.backend == "sqlite":
            db_path = Path(self.settings.sqlite_db_path)
            if str(db_path) != ":memory:":
                db_path.parent.mkdir(parents=True, exist_ok=True)
            self._sqlite_conn = sqlite3.connect(str(db_path), check_same_thread=False)
            self._sqlite_conn.row_factory = sqlite3.Row
            self._sqlite_conn.execute("PRAGMA foreign_keys = ON;")
            self._sqlite_conn.execute("PRAGMA journal_mode = WAL;")
            self._sqlite_conn.execute("PRAGMA synchronous = OFF;")

    def close(self) -> None:
        if self._sqlite_conn is not None:
            self._sqlite_conn.close()
            self._sqlite_conn = None

    def init_schema(self) -> None:
        if self.backend == "postgres":
            schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
            with psycopg.connect(self.settings.effective_dsn) as conn:
                with conn.cursor() as cur:
                    cur.execute(schema_sql)
                conn.commit()
        else:
            assert self._sqlite_conn is not None
            self._sqlite_conn.executescript(SQLITE_SCHEMA)
            self._sqlite_conn.commit()

    @contextmanager
    def connect(self) -> Iterator[Any]:
        if self.backend == "postgres":
            with psycopg.connect(self.settings.effective_dsn, row_factory=dict_row) as conn:
                yield conn
        else:
            assert self._sqlite_conn is not None
            yield self._sqlite_conn

    def reset_tables(self) -> None:
        tables = [
            "learning_candidates",
            "feedback",
            "revocations",
            "approvals",
            "tombstones",
            "checkpoints",
            "lineage",
            "patterns",
            "signals",
            "events",
        ]
        with self.connect() as conn:
            if self.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(f"TRUNCATE TABLE {', '.join(tables)} RESTART IDENTITY CASCADE;")
                conn.commit()
            else:
                for t in tables:
                    conn.execute(f"DELETE FROM {t};")
                conn.commit()

    def _to_json_str(self, value: Any) -> str:
        if isinstance(value, str):
            return value
        return json.dumps(value, ensure_ascii=True, separators=(",", ":"))

    def _from_json_val(self, value: Any, default: Any) -> Any:
        if value is None:
            return default
        if isinstance(value, (dict, list)):
            return value
        try:
            return json.loads(value)
        except Exception:
            return default

    # --- Events ---

    def insert_events(self, events: list[dict[str, Any]]) -> int:
        if not events:
            return 0
        with self.connect() as conn:
            if self.backend == "postgres":
                sql = """
                INSERT INTO events (
                  event_id, seed, seq, ts, account_id, event_type, channel,
                  ip, device_id, geo, amount_usd, payload_text,
                  is_planted_ato, planted_group, benign_group
                ) VALUES (
                  %(event_id)s, %(seed)s, %(seq)s, %(ts)s, %(account_id)s, %(event_type)s, %(channel)s,
                  %(ip)s, %(device_id)s, %(geo)s, %(amount_usd)s, %(payload_text)s,
                  %(is_planted_ato)s, %(planted_group)s, %(benign_group)s
                )
                ON CONFLICT (event_id) DO NOTHING
                """
                with conn.cursor() as cur:
                    cur.executemany(sql, events)
                conn.commit()
            else:
                sql = """
                INSERT OR IGNORE INTO events (
                  event_id, seed, seq, ts, account_id, event_type, channel,
                  ip, device_id, geo, amount_usd, payload_text,
                  is_planted_ato, planted_group, benign_group
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """
                rows = [
                    (
                        e["event_id"],
                        int(e["seed"]),
                        int(e["seq"]),
                        iso_utc(e["ts"]),
                        e["account_id"],
                        e["event_type"],
                        e["channel"],
                        e.get("ip"),
                        e.get("device_id"),
                        e.get("geo"),
                        e.get("amount_usd"),
                        e.get("payload_text"),
                        1 if e.get("is_planted_ato") else 0,
                        e.get("planted_group"),
                        e.get("benign_group"),
                    )
                    for e in events
                ]
                conn.executemany(sql, rows)
                conn.commit()
        return len(events)

    def get_events_by_ids(self, event_ids: list[str], seed: int | None = None) -> list[dict[str, Any]]:
        if not event_ids:
            return []
        with self.connect() as conn:
            if self.backend == "postgres":
                with conn.cursor() as cur:
                    if seed is not None:
                        cur.execute(
                            "SELECT * FROM events WHERE event_id = ANY(%s) AND seed = %s",
                            (event_ids, seed),
                        )
                    else:
                        cur.execute("SELECT * FROM events WHERE event_id = ANY(%s)", (event_ids,))
                    return [dict(r) for r in cur.fetchall()]
            else:
                placeholders = ",".join("?" for _ in event_ids)
                params: list[Any] = list(event_ids)
                sql = f"SELECT * FROM events WHERE event_id IN ({placeholders})"
                if seed is not None:
                    sql += " AND seed = ?"
                    params.append(seed)
                cur = conn.execute(sql, params)
                out = []
                for row in cur.fetchall():
                    d = dict(row)
                    d["is_planted_ato"] = bool(d["is_planted_ato"])
                    out.append(d)
                return out

    # --- Named velocity/entity queries Q1..Q6 ---

    def q1_login_velocity(self, account_id: str, ts: str | datetime, window_min: int = 10) -> dict[str, Any]:
        ts_dt = parse_iso(ts)
        if self.backend == "postgres":
            sql = load_query_sql("q1_login_velocity")
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"aid": account_id, "ts": ts_dt})
                return dict(cur.fetchone())
        lo = (ts_dt - timedelta(minutes=window_min)).astimezone(UTC).isoformat()
        hi = ts_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT count(*) AS fails_10m
                FROM events
                WHERE account_id = ? AND event_type = 'login_fail'
                  AND ts > ? AND ts <= ?
                """,
                (account_id, lo, hi),
            ).fetchone()
            return {"fails_10m": int(row["fails_10m"])}

    def q2_device_fanout(self, device_id: str, ts: str | datetime, days: int = 7) -> dict[str, Any]:
        ts_dt = parse_iso(ts)
        if self.backend == "postgres":
            sql = load_query_sql("q2_device_fanout")
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"did": device_id, "ts": ts_dt})
                return dict(cur.fetchone())
        lo = (ts_dt - timedelta(days=days)).astimezone(UTC).isoformat()
        hi = ts_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT count(DISTINCT account_id) AS accounts_on_device,
                       count(*) AS events_on_device
                FROM events
                WHERE device_id = ? AND ts <= ? AND ts > ?
                """,
                (device_id, hi, lo),
            ).fetchone()
            return {
                "accounts_on_device": int(row["accounts_on_device"]),
                "events_on_device": int(row["events_on_device"]),
            }

    def recent_events_for_account(
        self,
        account_id: str,
        ts: str | datetime,
        window_min: int,
        event_types: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        ts_dt = parse_iso(ts)
        lo = (ts_dt - timedelta(minutes=window_min)).astimezone(UTC).isoformat()
        hi = ts_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            if self.backend == "postgres":
                with conn.cursor() as cur:
                    if event_types:
                        cur.execute(
                            """
                            SELECT * FROM events
                            WHERE account_id = %s AND ts > %s AND ts <= %s
                              AND event_type = ANY(%s)
                            ORDER BY ts ASC
                            """,
                            (account_id, lo, hi, event_types),
                        )
                    else:
                        cur.execute(
                            """
                            SELECT * FROM events
                            WHERE account_id = %s AND ts > %s AND ts <= %s
                            ORDER BY ts ASC
                            """,
                            (account_id, lo, hi),
                        )
                    return [dict(r) for r in cur.fetchall()]
            else:
                params: list[Any] = [account_id, lo, hi]
                sql = "SELECT * FROM events WHERE account_id = ? AND ts > ? AND ts <= ?"
                if event_types:
                    ph = ",".join("?" for _ in event_types)
                    sql += f" AND event_type IN ({ph})"
                    params.extend(event_types)
                sql += " ORDER BY ts ASC"
                rows = conn.execute(sql, params).fetchall()
                out = []
                for r in rows:
                    d = dict(r)
                    d["is_planted_ato"] = bool(d["is_planted_ato"])
                    out.append(d)
                return out

    def recent_events_for_device(
        self, device_id: str, ts: str | datetime, days: int = 7
    ) -> list[dict[str, Any]]:
        ts_dt = parse_iso(ts)
        lo = (ts_dt - timedelta(days=days)).astimezone(UTC).isoformat()
        hi = ts_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            if self.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM events WHERE device_id = %s AND ts > %s AND ts <= %s ORDER BY ts ASC",
                        (device_id, lo, hi),
                    )
                    return [dict(r) for r in cur.fetchall()]
            else:
                rows = conn.execute(
                    "SELECT * FROM events WHERE device_id = ? AND ts > ? AND ts <= ? ORDER BY ts ASC",
                    (device_id, lo, hi),
                ).fetchall()
                out = []
                for r in rows:
                    d = dict(r)
                    d["is_planted_ato"] = bool(d["is_planted_ato"])
                    out.append(d)
                return out

    def q3_reset_chain(self, account_id: str, ts: str | datetime, window_min: int = 60) -> dict[str, Any]:
        ts_dt = parse_iso(ts)
        if self.backend == "postgres":
            sql = load_query_sql("q3_reset_chain")
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"aid": account_id, "ts": ts_dt})
                return dict(cur.fetchone())
        lo = (ts_dt - timedelta(minutes=window_min)).astimezone(UTC).isoformat()
        hi = ts_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT count(*) AS resets_1h,
                       max(CASE WHEN event_type = 'password_reset_confirm' THEN ts END) AS last_confirm
                FROM events
                WHERE account_id = ? AND event_type IN ('password_reset_request','password_reset_confirm')
                  AND ts > ? AND ts <= ?
                """,
                (account_id, lo, hi),
            ).fetchone()
            return {"resets_1h": int(row["resets_1h"]), "last_confirm": row["last_confirm"]}

    def q4_txn_velocity(self, account_id: str, ts: str | datetime, window_min: int = 30) -> dict[str, Any]:
        ts_dt = parse_iso(ts)
        if self.backend == "postgres":
            sql = load_query_sql("q4_txn_velocity")
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"aid": account_id, "ts": ts_dt})
                row = dict(cur.fetchone())
                row["sum_30m"] = float(row["sum_30m"] or 0)
                return row
        lo = (ts_dt - timedelta(minutes=window_min)).astimezone(UTC).isoformat()
        hi = ts_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT count(*) AS small_txns_30m,
                       COALESCE(sum(amount_usd), 0) AS sum_30m
                FROM events
                WHERE account_id = ? AND event_type IN ('small_txn','txn_attempt')
                  AND ts > ? AND ts <= ?
                """,
                (account_id, lo, hi),
            ).fetchone()
            return {
                "small_txns_30m": int(row["small_txns_30m"]),
                "sum_30m": float(row["sum_30m"] or 0.0),
            }

    def q5_geo_context(self, account_id: str, ts: str | datetime) -> list[dict[str, Any]]:
        ts_dt = parse_iso(ts)
        if self.backend == "postgres":
            sql = load_query_sql("q5_geo_context")
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"aid": account_id, "ts": ts_dt})
                return [dict(r) for r in cur.fetchall()]
        hi = ts_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT geo, ts FROM events WHERE account_id = ? AND ts <= ? ORDER BY ts DESC LIMIT 3",
                (account_id, hi),
            ).fetchall()
            return [dict(r) for r in rows]

    def q6_patterns_current(self, ts: str | datetime) -> list[dict[str, Any]]:
        ts_dt = parse_iso(ts)
        if self.backend == "postgres":
            sql = load_query_sql("q6_patterns_current")
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"ts": ts_dt})
                return [dict(r) for r in cur.fetchall()]
        hi = ts_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT pattern_id, text, valid_from, evidence_event_ids
                FROM patterns
                WHERE superseded_by IS NULL AND revoked_at IS NULL
                  AND valid_from <= ?
                  AND (valid_to IS NULL OR valid_to > ?)
                ORDER BY valid_from DESC
                LIMIT 10
                """,
                (hi, hi),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["evidence_event_ids"] = self._from_json_val(d["evidence_event_ids"], [])
                out.append(d)
            return out

    def q6_patterns_at(self, at: str | datetime) -> list[dict[str, Any]]:
        at_dt = parse_iso(at)
        if self.backend == "postgres":
            sql = load_query_sql("q6_patterns_at")
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"at": at_dt})
                return [dict(r) for r in cur.fetchall()]
        at_s = at_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT pattern_id, text, valid_from, valid_to, superseded_by
                FROM patterns
                WHERE valid_from <= ?
                  AND (valid_to IS NULL OR valid_to > ?)
                  AND (revoked_at IS NULL OR revoked_at > ?)
                ORDER BY valid_from DESC
                """,
                (at_s, at_s, at_s),
            ).fetchall()
            return [dict(r) for r in rows]

    def q8_device_ring(self, ts: str | datetime, *, min_accounts: int = 3, days: int = 7) -> list[dict[str, Any]]:
        ts_dt = parse_iso(ts)
        if self.backend == "postgres":
            sql = load_query_sql("q8_device_ring")
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"ts": ts_dt, "min_accounts": min_accounts})
                return [dict(r) for r in cur.fetchall()]
        lo = (ts_dt - timedelta(days=days)).astimezone(UTC).isoformat()
        hi = ts_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT device_id,
                       count(DISTINCT account_id) AS accounts,
                       group_concat(DISTINCT account_id) AS members_csv,
                       min(ts) AS first_seen,
                       max(ts) AS last_seen
                FROM events
                WHERE device_id IS NOT NULL AND ts <= ? AND ts > ?
                GROUP BY device_id
                HAVING count(DISTINCT account_id) >= ?
                ORDER BY accounts DESC, device_id ASC
                """,
                (hi, lo, min_accounts),
            ).fetchall()
            out = []
            for r in rows:
                members = sorted((r["members_csv"] or "").split(",")) if r["members_csv"] else []
                out.append(
                    {
                        "device_id": r["device_id"],
                        "accounts": int(r["accounts"]),
                        "members": members,
                        "first_seen": r["first_seen"],
                        "last_seen": r["last_seen"],
                    }
                )
            return out

    def q8_ip_ring(self, ts: str | datetime, *, min_accounts: int = 3, hours: int = 24) -> list[dict[str, Any]]:
        ts_dt = parse_iso(ts)
        if self.backend == "postgres":
            sql = load_query_sql("q8_ip_ring")
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"ts": ts_dt, "min_accounts": min_accounts})
                return [dict(r) for r in cur.fetchall()]
        lo = (ts_dt - timedelta(hours=hours)).astimezone(UTC).isoformat()
        hi = ts_dt.astimezone(UTC).isoformat()
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT ip,
                       count(DISTINCT account_id) AS accounts,
                       group_concat(DISTINCT account_id) AS members_csv,
                       min(ts) AS first_seen,
                       max(ts) AS last_seen
                FROM events
                WHERE ip IS NOT NULL AND ts <= ? AND ts > ?
                GROUP BY ip
                HAVING count(DISTINCT account_id) >= ?
                ORDER BY accounts DESC, ip ASC
                """,
                (hi, lo, min_accounts),
            ).fetchall()
            out = []
            for r in rows:
                members = sorted((r["members_csv"] or "").split(",")) if r["members_csv"] else []
                out.append(
                    {
                        "ip": r["ip"],
                        "accounts": int(r["accounts"]),
                        "members": members,
                        "first_seen": r["first_seen"],
                        "last_seen": r["last_seen"],
                    }
                )
            return out

    # --- Signals ---

    def signal_hash_exists(self, text_hash: str) -> bool:
        with self.connect() as conn:
            if self.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 FROM signals WHERE text_hash = %s LIMIT 1", (text_hash,))
                    return cur.fetchone() is not None
            row = conn.execute("SELECT 1 FROM signals WHERE text_hash = ? LIMIT 1", (text_hash,)).fetchone()
            return row is not None

    def insert_signal(self, row: dict[str, Any]) -> None:
        with self.connect() as conn:
            if self.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO signals (
                          signal_id, memory_id, datapack, kind, event_ids, ts, agent, text, text_hash
                        ) VALUES (%s, %s, 'signals', %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            row["signal_id"],
                            row["memory_id"],
                            row["kind"],
                            row["event_ids"],
                            parse_iso(row["ts"]),
                            row["agent"],
                            row["text"],
                            row["text_hash"],
                        ),
                    )
                conn.commit()
            else:
                conn.execute(
                    """
                    INSERT INTO signals (
                      signal_id, memory_id, datapack, kind, event_ids, ts, agent, text, text_hash, created_at
                    ) VALUES (?, ?, 'signals', ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        row["signal_id"],
                        row["memory_id"],
                        row["kind"],
                        self._to_json_str(row["event_ids"]),
                        iso_utc(row["ts"]),
                        row["agent"],
                        row["text"],
                        row["text_hash"],
                        iso_utc(),
                    ),
                )
                conn.commit()

    def list_signals(self, limit: int = 200) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if self.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM signals ORDER BY ts DESC LIMIT %s", (limit,))
                    return [dict(r) for r in cur.fetchall()]
            rows = conn.execute("SELECT * FROM signals ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["event_ids"] = self._from_json_val(d["event_ids"], [])
                out.append(d)
            return out

    def count_rows(self, table: str) -> int:
        allowed = {
            "events",
            "signals",
            "patterns",
            "lineage",
            "revocations",
            "tombstones",
            "checkpoints",
            "approvals",
            "feedback",
            "learning_candidates",
        }
        if table not in allowed:
            raise ValueError(f"Invalid table: {table!r}")
        with self.connect() as conn:
            if self.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(f"SELECT count(*) AS c FROM {table}")
                    return int(cur.fetchone()["c"])
            row = conn.execute(f"SELECT count(*) AS c FROM {table}").fetchone()
            return int(row["c"])


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args or args[0] == "init":
        db = Database()
        db.init_schema()
        print(f"DB initialized (backend={db.backend})")
        db.close()
        return 0
    print("Usage: python -m watchtower.db init", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
