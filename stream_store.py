"""SQLite store for Streaming API events.

Shared by collector.py (writes) and server.py (reads).
This module deliberately does not depend on pycentral/protobuf, so the MCP server
keeps working when streaming is not used.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

STATE_DIR = Path(os.environ.get("CENTRAL_STATE_DIR", Path.home() / ".aruba-central-mcp"))


def db_path() -> Path:
    custom = os.environ.get("CENTRAL_STREAM_DB")
    if custom:
        return Path(custom).expanduser()
    mock = os.environ.get("CENTRAL_MOCK", "").lower() in ("1", "true", "yes")
    return STATE_DIR / ("stream-mock.db" if mock else "stream.db")


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,          -- epoch seconds (CloudEvent time, else time received)
    topic     TEXT NOT NULL,          -- alert-events, ap-events, clients-events, ...
    ce_type   TEXT,                   -- CloudEvent type / protobuf message name
    serial    TEXT,                   -- related device serial (if any)
    mac       TEXT,                   -- related client MAC (if any)
    site_id   TEXT,
    severity  TEXT,
    summary   TEXT,                   -- one-line summary for the model
    data      TEXT                    -- full payload (JSON)
);
CREATE INDEX IF NOT EXISTS idx_events_ts     ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_serial ON events(serial, ts);
CREATE INDEX IF NOT EXISTS idx_events_mac    ON events(mac, ts);
CREATE INDEX IF NOT EXISTS idx_events_site   ON events(site_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_topic  ON events(topic, ts);

CREATE TABLE IF NOT EXISTS topic_status (
    topic           TEXT PRIMARY KEY,
    state           TEXT,             -- connecting / connected / reconnecting / error / stopped
    connected_since REAL,
    last_event_ts   REAL,
    event_count     INTEGER DEFAULT 0,
    last_error      TEXT,
    updated_ts      REAL
);
"""


def connect(readonly: bool = False) -> sqlite3.Connection:
    path = db_path()
    if readonly:
        if not path.exists():
            raise FileNotFoundError(str(path))
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path, timeout=10, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.executescript(SCHEMA)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    conn.row_factory = sqlite3.Row
    return conn


# ---------------------------------------------------------------------------
# Extract common fields from payloads whose shape differs per topic
# ---------------------------------------------------------------------------

SERIAL_KEYS = ("serial_number", "serialNumber", "serial", "device_serial", "deviceSerial",
               "ap_serial", "sw_serial", "gw_serial", "source_serial")
MAC_KEYS = ("client_mac", "clientMac", "sta_mac", "station_mac", "mac_address", "macAddress", "mac")
SITE_KEYS = ("site_id", "siteId")
SEVERITY_KEYS = ("severity",)


def _find(obj: Any, keys: Iterable[str], depth: int = 0) -> str | None:
    """First value for any of the keys (breadth-first, max depth 6)."""
    if depth > 6:
        return None
    if isinstance(obj, dict):
        for k in keys:
            v = obj.get(k)
            if isinstance(v, (str, int)) and str(v).strip():
                return str(v)
        for v in obj.values():
            if isinstance(v, (dict, list)):
                found = _find(v, keys, depth + 1)
                if found:
                    return found
    elif isinstance(obj, list):
        for v in obj[:20]:
            found = _find(v, keys, depth + 1)
            if found:
                return found
    return None


def normalize_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    hexchars = "".join(c for c in mac.lower() if c in "0123456789abcdef")
    if len(hexchars) != 12:
        return mac.lower()
    return ":".join(hexchars[i:i + 2] for i in range(0, 12, 2))


def summarize(topic: str, ce_type: str, data: dict) -> str:
    """An informative one-line summary for the model."""
    def g(*keys: str) -> str:
        return _find(data, keys) or ""

    if topic == "alert-events":
        parts = [g("severity"), g("name"), "-", g("summary") or g("notes")]
        state = g("state") or g("operation")
        return " ".join(p for p in parts if p).strip(" -") + (f" [{state}]" if state else "")
    if topic == "audit-trail-events":
        return " ".join(p for p in (g("category"), g("action"), "-", g("description")) if p).strip(" -")
    short = ce_type.rsplit(".", 1)[-1] if ce_type else topic
    name = g("device_name", "deviceName", "hostname", "name")
    status = g("status", "state", "oper_status", "operStatus", "client_state")
    reason = g("reason", "failure_reason", "failureReason", "description", "event_name", "eventName")
    bits = [short, name, status, reason]
    return " | ".join(b for b in bits if b)


def parse_ts(value: Any) -> float | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        return v / 1000 if v > 1e12 else v
    s = str(value)
    if s.isdigit():
        return parse_ts(int(s))
    try:
        from datetime import datetime
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def insert_event(conn: sqlite3.Connection, topic: str, ce_type: str, data: dict,
                 ts: float | None = None) -> None:
    ts = ts or parse_ts(_find(data, ("time", "timestamp", "occurred_on", "created_at"))) or time.time()
    conn.execute(
        "INSERT INTO events (ts, topic, ce_type, serial, mac, site_id, severity, summary, data) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (
            ts,
            topic,
            ce_type,
            _find(data, SERIAL_KEYS),
            normalize_mac(_find(data, MAC_KEYS)),
            _find(data, SITE_KEYS),
            _find(data, SEVERITY_KEYS),
            summarize(topic, ce_type, data)[:500],
            json.dumps(data, ensure_ascii=False, default=str),
        ),
    )


def set_status(conn: sqlite3.Connection, topic: str, **fields: Any) -> None:
    fields["updated_ts"] = time.time()
    cols = ", ".join(fields)
    placeholders = ", ".join("?" for _ in fields)
    updates = ", ".join(f"{k}=excluded.{k}" for k in fields)
    conn.execute(
        f"INSERT INTO topic_status (topic, {cols}) VALUES (?, {placeholders}) "
        f"ON CONFLICT(topic) DO UPDATE SET {updates}",
        (topic, *fields.values()),
    )


def bump_count(conn: sqlite3.Connection, topic: str, ts: float) -> None:
    conn.execute(
        "UPDATE topic_status SET event_count = event_count + 1, last_event_ts = ?, updated_ts = ? "
        "WHERE topic = ?",
        (ts, time.time(), topic),
    )


def prune(conn: sqlite3.Connection, retention_hours: float) -> int:
    cur = conn.execute("DELETE FROM events WHERE ts < ?", (time.time() - retention_hours * 3600,))
    return cur.rowcount
