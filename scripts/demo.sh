#!/usr/bin/env bash
# End to end: scan the insecure samples, scan the fixed samples, parse audit
# logs, load everything into SQLite, print the KPI report. Needs python3 and go.
set -euo pipefail
cd "$(dirname "$0")/.."
out=out; rm -rf "$out"; mkdir -p "$out"

command -v go >/dev/null || { echo "go is required: https://go.dev/dl/"; exit 1; }
python3 -c "import yaml" 2>/dev/null || { echo "run: pip install -r requirements.txt"; exit 1; }

go build -o "$out/eventparse" ./cmd/eventparse

echo "== scan 1: insecure baseline"
python3 -m posture scan --terraform samples/terraform/plan-before.json --k8s samples/k8s/before \
  --out "$out/findings-1.json" --codequality "$out/gl-code-quality-report.json" > /dev/null
python3 -m posture load --db "$out/posture.db" --findings "$out/findings-1.json" \
  --scan-id run-1 --at 2026-12-01T09:00:00Z --source demo

echo "== scan 2: after remediation"
python3 -m posture scan --terraform samples/terraform/plan-after.json --k8s samples/k8s/after \
  --out "$out/findings-2.json" > /dev/null
"$out/eventparse" samples/events/raw.jsonl > "$out/events.jsonl"
python3 -m posture load --db "$out/posture.db" --findings "$out/findings-2.json" \
  --scan-id run-2 --at 2026-12-04T15:00:00Z --source demo --events "$out/events.jsonl"

echo
python3 -m posture report --db "$out/posture.db" --json "$out/report.json" --markdown "$out/report.md"
