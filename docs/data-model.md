# Data model

A small star schema in SQLite. Facts are findings and events. Dimensions are rules, resources and scans. SQLite keeps the demo to one file; the same tables port to Postgres or a warehouse without changes to the loader logic.

```mermaid
erDiagram
  dim_rule ||--o{ fact_finding : classifies
  dim_resource ||--o{ fact_finding : affects
  dim_scan ||--o{ fact_finding : "observed in"
  dim_rule {
    text rule_id PK
    text title
    text severity
    text cloud
    text category
    text remediation
  }
  dim_resource {
    text resource PK
    text cloud
    text kind
  }
  dim_scan {
    text scan_id PK
    text scanned_at
    text source
    int finding_count
  }
  fact_finding {
    text finding_id PK
    text source PK
    text rule_id FK
    text resource FK
    text first_seen
    text last_seen
    text closed_at
  }
  fact_event {
    text event_id PK
    text ts
    text cloud
    text rule_id
    text severity
    text principal
    text source_ip
  }
```

## Grain

- `fact_finding`: one row per (finding, source). A finding is the pair (rule, resource), hashed into `finding_id`, so the same issue is the same row in every scan.
- `fact_event`: one row per detection. `event_id` is a hash of the rule, time and raw line, so reloading a file does not duplicate rows.
- `dim_scan`: one row per scan run.

## Load rules

1. A scan is loaded once. Loading the same `scan_id` again does nothing.
2. A finding that appears for the first time is inserted with `first_seen = scanned_at`.
3. A finding that appears again updates `last_seen`. If it had been closed, it reopens, which counts as a regression.
4. A finding of the same `source` that is missing from this scan is closed with `closed_at = scanned_at`. Other sources are never touched, so a Kubernetes scan cannot close Terraform findings.

Time to fix is `closed_at - first_seen`. It is measured between scans, so its resolution is the scan interval.

## Queries behind the report

```sql
-- open findings by severity
SELECT r.severity, COUNT(*) FROM fact_finding f JOIN dim_rule r USING(rule_id)
WHERE f.closed_at IS NULL GROUP BY r.severity;

-- fix rate
SELECT 100.0 * SUM(closed_at IS NOT NULL) / COUNT(*) FROM fact_finding;

-- repeat offenders: resources that regressed
SELECT resource, COUNT(*) FROM fact_finding GROUP BY resource HAVING COUNT(DISTINCT first_seen) > 1;
```
