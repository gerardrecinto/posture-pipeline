"""Load findings and events into a SQLite star schema and track finding lifecycle.

A finding is open while it appears in the latest scan of its source. When a
later scan of the same source no longer has it, it is closed with that scan's
timestamp, which gives time to remediate.
"""
from __future__ import annotations

import json
import sqlite3

from .model import RULES, Finding
from . import rules_k8s, rules_tf  # noqa: F401  (registers rules)

SCHEMA = """
CREATE TABLE IF NOT EXISTS dim_rule (
  rule_id TEXT PRIMARY KEY, title TEXT, severity TEXT, cloud TEXT,
  category TEXT, remediation TEXT);
CREATE TABLE IF NOT EXISTS dim_scan (
  scan_id TEXT PRIMARY KEY, scanned_at TEXT NOT NULL, source TEXT NOT NULL,
  finding_count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS dim_resource (
  resource TEXT PRIMARY KEY, cloud TEXT, kind TEXT);
CREATE TABLE IF NOT EXISTS fact_finding (
  finding_id TEXT, source TEXT, rule_id TEXT NOT NULL REFERENCES dim_rule(rule_id),
  resource TEXT NOT NULL REFERENCES dim_resource(resource), message TEXT,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, closed_at TEXT,
  PRIMARY KEY (finding_id, source));
CREATE TABLE IF NOT EXISTS fact_event (
  event_id TEXT PRIMARY KEY, ts TEXT NOT NULL, cloud TEXT, rule_id TEXT,
  severity TEXT, principal TEXT, source_ip TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_finding_open ON fact_finding(closed_at, rule_id);
CREATE INDEX IF NOT EXISTS ix_event_ts ON fact_event(ts);
"""


def connect(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    return con


def _kind(resource: str) -> str:
    return resource.split(".")[0].split("/")[0] if resource else ""


def load_findings(con, findings: list[Finding], scan_id: str, scanned_at: str, source: str) -> dict:
    """Idempotent: loading the same scan_id twice changes nothing."""
    if con.execute("SELECT 1 FROM dim_scan WHERE scan_id=?", (scan_id,)).fetchone():
        return {"skipped": True, "opened": 0, "closed": 0, "kept": 0}
    for r in RULES.values():
        con.execute("INSERT OR REPLACE INTO dim_rule VALUES (?,?,?,?,?,?)",
                    (r.rule_id, r.title, r.severity, r.cloud, r.category, r.remediation))
    seen: set[str] = set()
    opened = kept = 0
    for f in findings:
        seen.add(f.key)
        cloud = RULES[f.rule_id].cloud
        con.execute("INSERT OR IGNORE INTO dim_resource VALUES (?,?,?)", (f.resource, cloud, _kind(f.resource)))
        row = con.execute("SELECT closed_at FROM fact_finding WHERE finding_id=? AND source=?",
                          (f.key, source)).fetchone()
        if row is None:
            con.execute("INSERT INTO fact_finding VALUES (?,?,?,?,?,?,?,NULL)",
                        (f.key, source, f.rule_id, f.resource, f.message, scanned_at, scanned_at))
            opened += 1
        else:  # still present, or regressed after being closed
            con.execute("UPDATE fact_finding SET last_seen=?, closed_at=NULL, message=? "
                        "WHERE finding_id=? AND source=?", (scanned_at, f.message, f.key, source))
            kept += 1
    closed = 0
    for fid, in con.execute("SELECT finding_id FROM fact_finding WHERE source=? AND closed_at IS NULL",
                            (source,)).fetchall():
        if fid not in seen:
            con.execute("UPDATE fact_finding SET closed_at=? WHERE finding_id=? AND source=?",
                        (scanned_at, fid, source))
            closed += 1
    con.execute("INSERT INTO dim_scan VALUES (?,?,?,?)", (scan_id, scanned_at, source, len(findings)))
    con.commit()
    return {"skipped": False, "opened": opened, "closed": closed, "kept": kept}


def load_events(con, lines) -> int:
    n = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        e = json.loads(line)
        cur = con.execute("INSERT OR IGNORE INTO fact_event VALUES (?,?,?,?,?,?,?,?)",
                          (e["event_id"], e["ts"], e["cloud"], e["rule_id"], e["severity"],
                           e.get("principal", ""), e.get("source_ip", ""), e.get("detail", "")))
        n += cur.rowcount
    con.commit()
    return n
