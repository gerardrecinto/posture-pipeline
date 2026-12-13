# Tactical security roadmap

A working plan, ordered by risk reduced per week of effort. Items marked done exist in this repo today.

## Now (0 to 30 days)

- Done: scan Terraform plans and Kubernetes manifests in every merge request, with findings on the diff.
- Done: one warehouse for findings and audit-log detections, with time-to-fix.
- Gate `high` findings in production repos. Start in warn mode for two weeks to learn the noise.
- Turn on audit logs in every account and subscription and ship them to one place.
- MFA on every human identity. Remove long-lived access keys.

## Next (30 to 90 days)

- Admission control in clusters (Kyverno or Gatekeeper) using the same standards as the scanner, so the manifest rules also hold at deploy time.
- Drift detection: compare live cloud state with the last plan and open findings for manual changes.
- Image signing and verification. SBOM per build.
- Per-team posture report in the warehouse, sent weekly.

## Later (90+ days)

- Move the warehouse to Postgres or a columnar store as event volume grows.
- Exception workflow with owners and expiry dates.
- Attack-path view: join findings with exposure (public IP, role chain) to rank by blast radius.

## How we know it works

- Open critical and high findings, by cloud and team.
- Time to fix by severity.
- Percent of repos with the gate on.
- Regression count: findings that reopen.
