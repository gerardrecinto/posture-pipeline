"""Rebuild docs/index.html from the template and the real demo output (run scripts/demo.sh first)."""
import html
import json
import re
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
from posture import rules_k8s, rules_tf  # noqa: E402,F401
from posture.model import RULES  # noqa: E402

rep = json.loads((root / "out/report.json").read_text())
scan = subprocess.run([sys.executable, "-m", "posture", "scan", "--terraform", "samples/terraform/plan-before.json",
                       "--k8s", "samples/k8s/before"], cwd=root, capture_output=True, text=True)
lines = scan.stdout.splitlines()[:12]
cls = {"high": "hi", "medium": "md", "low": "lo"}
scan_out = "\n".join(
    f'<span class="{cls.get(l.split()[0], "")}">{html.escape(l)}</span>' for l in lines
) + f'\n<span class="dim">... {scan.stderr.strip()}</span>'
sev = rep["open_by_severity"]
rl = [f"open findings   {rep['open_total']}  (high {sev['high']}, medium {sev['medium']}, low {sev['low']})",
      f"fix rate        {rep['fix_rate_pct']}%  ({rep['closed']} of {rep['total_findings_seen']} ever seen)",
      f"mean time fix   {rep['mean_hours_to_fix']} h", "", "still open:"]
rl += [f"  {r['rule_id']:<13}{r['severity']:<7}{r['title']}" for r in rep["top_rules"]]
rl += ["", "runtime events:"] + [f"  {r['rule_id']:<13}x{r['count']}" for r in rep["top_event_rules"]]
rl += ["", "scans:"] + [f"  {t['scan_id']}  {t['scanned_at']}  {t['findings']} findings" for t in rep["scan_trend"]]
report_out = html.escape("\n".join(rl))

n_go = len(re.findall(r'"EVT-', (root / "eventparse/detect.go").read_text().split("var Rules")[1]))
by_cloud = {}
for r in RULES.values():
    by_cloud.setdefault(r.cloud, []).append(r)
names = {"aws": "AWS", "azure": "Azure", "gcp": "GCP", "k8s": "Kubernetes"}
cards = "".join(
    f'<div class="card"><h3>{names[c]} <span class="tag">{len(rs)} rules</span></h3><p>'
    + html.escape("; ".join(sorted({r.title for r in rs})[:3])) + ".</p></div>"
    for c, rs in by_cloud.items())
py = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=root, capture_output=True, text=True).stdout.strip().splitlines()[-1]
first = rep["scan_trend"][0]["findings"]

page = (root / "scripts/site_template.html").read_text()
for k, v in {"rules_total": len(RULES), "clouds": "AWS, Azure, GCP and Kubernetes", "events_rules": n_go,
             "first": first, "open_total": rep["open_total"], "mttr": rep["mean_hours_to_fix"],
             "scan_output": scan_out, "report_output": report_out, "cards": cards,
             "py_tests": py.split(" in ")[0]}.items():
    page = page.replace("{{" + k + "}}", str(v))
(root / "docs/index.html").write_text(page)
(root / "docs/.nojekyll").write_text("")
print("wrote docs/index.html")
