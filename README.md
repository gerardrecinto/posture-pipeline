# posture-pipeline

**Live site: https://gerardrecinto.github.io/posture-pipeline/**

Cloud and Kubernetes security posture, from commit to KPI report. It scans Terraform plans (AWS, Azure, GCP) and Kubernetes manifests, parses cloud audit logs in Go, loads a SQLite star schema, and reports open findings and time to fix. GitLab CI and GitHub Actions included.

## Run it

Needs Python 3.10+ and Go 1.23+. No cloud account.

```
git clone https://github.com/gerardrecinto/posture-pipeline && cd posture-pipeline
pip install -r requirements.txt
bash scripts/demo.sh
```

The demo scans an insecure sample, loads it, scans the fixed sample, parses sample audit logs, and prints the report: 35 open findings down to 2, with the mean time to fix. The sample data is hand-written, so those numbers describe the demo only.

## What is in it

| Path | What it does |
|---|---|
| `posture/rules_tf.py` | 23 Terraform plan rules across AWS, Azure and GCP |
| `posture/rules_k8s.py` | 18 Kubernetes rules: workload hardening, RBAC, network, reliability for high traffic |
| `eventparse/` | Go parser that turns CloudTrail, Azure Activity and GCP audit logs into 10 detections |
| `posture/etl.py` | Loads findings and events, tracks open, closed and reopened findings |
| `posture/report.py` | KPIs as Markdown and JSON, and a GitLab Code Quality report |
| `terraform/baseline/` | Secure baseline modules for AWS, Azure and GCP |
| `.gitlab-ci.yml` | test, scan with a severity gate, warehouse and report, Pages |
| `docs/` | [Standards](docs/standards.md), [data model](docs/data-model.md), [architecture review](docs/architecture-review.md), [roadmap](docs/roadmap.md) |

## Use it on a real plan

```
terraform plan -out plan.out && terraform show -json plan.out > plan.json
python -m posture scan --terraform plan.json --k8s k8s/ --fail-on high --out findings.json
python -m posture load --db posture.db --findings findings.json --scan-id "$CI_COMMIT_SHA" --at "$(date -u +%FT%TZ)" --source my-repo
python -m posture report --db posture.db
```

Run one `--source` per repo or environment. A scan only closes findings from its own source.

## Verified

- `python -m pytest`, `go test -race ./...`, `bash scripts/demo.sh`, `terraform fmt` on all modules, and `terraform validate` on the Azure and GCP modules.
- `terraform validate` on the AWS module did not finish here: the AWS provider timed out starting on this machine. It runs in CI.
- The sample plans and audit logs are fixtures written to the real formats, not captures from a live account.
- The GitLab pipeline has not run on a live GitLab runner. It is valid YAML and mirrors the GitHub workflow, which does run.

MIT licensed.
