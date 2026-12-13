"""KPIs from the warehouse, as JSON and Markdown, plus GitLab Code Quality output."""
from __future__ import annotations

import json
from datetime import datetime

from .model import RULES, SEVERITIES, Finding

CQ_SEVERITY = {"info": "info", "low": "minor", "medium": "major", "high": "critical", "critical": "blocker"}


def _t(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def kpis(con) -> dict:
    q = lambda sql, *a: con.execute(sql, a).fetchall()  # noqa: E731
    open_by_sev = {s: 0 for s in SEVERITIES}
    for sev, n in q("SELECT r.severity, COUNT(*) FROM fact_finding f JOIN dim_rule r USING(rule_id) "
                    "WHERE f.closed_at IS NULL GROUP BY r.severity"):
        open_by_sev[sev] = n
    open_by_cloud = dict(q("SELECT r.cloud, COUNT(*) FROM fact_finding f JOIN dim_rule r USING(rule_id) "
                           "WHERE f.closed_at IS NULL GROUP BY r.cloud ORDER BY 2 DESC"))
    open_by_cat = dict(q("SELECT r.category, COUNT(*) FROM fact_finding f JOIN dim_rule r USING(rule_id) "
                         "WHERE f.closed_at IS NULL GROUP BY r.category ORDER BY 2 DESC"))
    top = [{"rule_id": a, "title": b, "severity": c, "open": d} for a, b, c, d in q(
        "SELECT r.rule_id, r.title, r.severity, COUNT(*) FROM fact_finding f JOIN dim_rule r USING(rule_id) "
        "WHERE f.closed_at IS NULL GROUP BY r.rule_id ORDER BY 4 DESC, r.rule_id LIMIT 5")]
    total, closed = q("SELECT COUNT(*), SUM(closed_at IS NOT NULL) FROM fact_finding")[0]
    hours = [(_t(c) - _t(f)).total_seconds() / 3600
             for f, c in q("SELECT first_seen, closed_at FROM fact_finding WHERE closed_at IS NOT NULL")]
    trend = [{"scan_id": a, "scanned_at": b, "source": c, "findings": d} for a, b, c, d in q(
        "SELECT scan_id, scanned_at, source, finding_count FROM dim_scan ORDER BY scanned_at, scan_id")]
    events = dict(q("SELECT severity, COUNT(*) FROM fact_event GROUP BY severity"))
    top_events = [{"rule_id": a, "count": n} for a, n in q(
        "SELECT rule_id, COUNT(*) FROM fact_event GROUP BY rule_id ORDER BY 2 DESC, 1 LIMIT 5")]
    return {
        "open_total": sum(open_by_sev.values()),
        "open_by_severity": open_by_sev,
        "open_by_cloud": open_by_cloud,
        "open_by_category": open_by_cat,
        "top_rules": top,
        "total_findings_seen": total or 0,
        "closed": closed or 0,
        "fix_rate_pct": round(100 * (closed or 0) / total, 1) if total else 0.0,
        "mean_hours_to_fix": round(sum(hours) / len(hours), 1) if hours else None,
        "scan_trend": trend,
        "events_by_severity": events,
        "top_event_rules": top_events,
    }


def markdown(k: dict) -> str:
    sev = k["open_by_severity"]
    lines = [
        "# Security posture report", "",
        f"Open findings: **{k['open_total']}** "
        f"(critical {sev['critical']}, high {sev['high']}, medium {sev['medium']}, low {sev['low']})", "",
        f"Fix rate: **{k['fix_rate_pct']}%** ({k['closed']} of {k['total_findings_seen']} ever seen). "
        f"Mean time to fix: **{k['mean_hours_to_fix']} h**." if k["mean_hours_to_fix"] is not None
        else f"Fix rate: **{k['fix_rate_pct']}%**. Mean time to fix: n/a (nothing closed yet).", "",
        "## Open by cloud", "", "| Cloud | Open |", "|---|---|",
        *[f"| {c} | {n} |" for c, n in k["open_by_cloud"].items()], "",
        "## Top open rules", "", "| Rule | Severity | Open | Title |", "|---|---|---|---|",
        *[f"| {r['rule_id']} | {r['severity']} | {r['open']} | {r['title']} |" for r in k["top_rules"]], "",
        "## Runtime events", "", "| Rule | Events |", "|---|---|",
        *[f"| {r['rule_id']} | {r['count']} |" for r in k["top_event_rules"]], "",
        "## Scan trend", "", "| Scan | When | Source | Findings |", "|---|---|---|---|",
        *[f"| {t['scan_id']} | {t['scanned_at']} | {t['source']} | {t['findings']} |" for t in k["scan_trend"]],
        "",
    ]
    return "\n".join(lines)


def code_quality(findings: list[Finding]) -> list[dict]:
    """GitLab Code Quality report: shows findings on the merge request diff."""
    out = []
    for f in findings:
        r = RULES[f.rule_id]
        out.append({
            "description": f"{r.title}: {f.message} ({f.resource})",
            "check_name": f.rule_id,
            "fingerprint": f.key,
            "severity": CQ_SEVERITY[r.severity],
            "location": {"path": f.path or "unknown", "lines": {"begin": 1}},
        })
    return out
