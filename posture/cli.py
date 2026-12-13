"""posture scan | load | report"""
from __future__ import annotations

import argparse
import json
import sys

from . import etl, report, rules_k8s, rules_tf
from .model import RULES, Finding, sev_rank


def _scan(a) -> int:
    findings: list[Finding] = []
    for p in a.terraform or []:
        findings += rules_tf.scan_file(p)
    for p in a.k8s or []:
        findings += rules_k8s.scan_dir(p)
    findings.sort(key=lambda f: (-sev_rank(RULES[f.rule_id].severity), f.rule_id, f.resource))
    doc = [dict(f.to_dict(), severity=RULES[f.rule_id].severity, title=RULES[f.rule_id].title)
           for f in findings]
    if a.out:
        with open(a.out, "w") as fh:
            json.dump(doc, fh, indent=2)
    if a.codequality:
        with open(a.codequality, "w") as fh:
            json.dump(report.code_quality(findings), fh, indent=2)
    for d in doc:
        print(f"{d['severity']:<8} {d['rule_id']:<12} {d['resource']}  {d['message']}")
    print(f"{len(doc)} findings", file=sys.stderr)
    if a.fail_on:
        limit = sev_rank(a.fail_on)
        if any(sev_rank(d["severity"]) >= limit for d in doc):
            print(f"gate failed: finding at or above {a.fail_on}", file=sys.stderr)
            return 1
    return 0


def _load(a) -> int:
    con = etl.connect(a.db)
    with open(a.findings) as fh:
        raw = json.load(fh)
    findings = [Finding(d["rule_id"], d["resource"], d["message"], d.get("path", "")) for d in raw]
    res = etl.load_findings(con, findings, a.scan_id, a.at, a.source)
    print(json.dumps(res))
    if a.events:
        with open(a.events) as fh:
            print(json.dumps({"events_loaded": etl.load_events(con, fh)}))
    return 0


def _report(a) -> int:
    k = report.kpis(etl.connect(a.db))
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(k, fh, indent=2)
    md = report.markdown(k)
    if a.markdown:
        with open(a.markdown, "w") as fh:
            fh.write(md)
    print(md)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="posture")
    sp = p.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("scan", help="scan Terraform plan JSON and Kubernetes manifests")
    s.add_argument("--terraform", nargs="*", metavar="PLAN_JSON")
    s.add_argument("--k8s", nargs="*", metavar="DIR_OR_FILE")
    s.add_argument("--out", help="write findings JSON")
    s.add_argument("--codequality", help="write GitLab Code Quality JSON")
    s.add_argument("--fail-on", choices=["low", "medium", "high", "critical"])
    s.set_defaults(fn=_scan)
    l = sp.add_parser("load", help="load findings (and events) into the SQLite warehouse")
    l.add_argument("--db", required=True)
    l.add_argument("--findings", required=True)
    l.add_argument("--scan-id", required=True)
    l.add_argument("--at", required=True, help="scan time, ISO 8601")
    l.add_argument("--source", default="default", help="what was scanned; closes findings per source")
    l.add_argument("--events", help="JSONL from eventparse")
    l.set_defaults(fn=_load)
    r = sp.add_parser("report", help="print KPIs")
    r.add_argument("--db", required=True)
    r.add_argument("--json")
    r.add_argument("--markdown")
    r.set_defaults(fn=_report)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
