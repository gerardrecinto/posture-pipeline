# Architecture review template

Use this for a new service or a major change. Each section names the finding rules that back it, so a review turns into scan output.

## 1. Scope and data

- What does the service do and what data does it hold? Classify the data.
- Entry points: public endpoints, queues, admin paths, CI credentials.
- Trust boundaries: internet, VPC or VNet, cluster, namespace.

## 2. Identity and access

- One identity per workload. No shared keys. Short-lived credentials where the cloud supports them.
- Least privilege roles. Check AWS-IAM-001, GCP-IAM-001, K8S-RBAC-001/002.

## 3. Network

- Default deny between namespaces and subnets. Check K8S-NET-002, AWS-NET-001, AZ-NET-001, GCP-NET-001.
- Only the load balancer is public. Databases and caches are private.

## 4. Data protection

- Encryption at rest and in transit. Keys with rotation and purge protection. Check AWS-RDS-001, AZ-KV-001.
- Backups tested by restoring, not by existing.

## 5. Scale and failure

For a service that takes high traffic:

- Stateless tiers behind autoscaling: HPA on CPU or a request-rate metric, with a sensible max. K8S-REL-001.
- Capacity under node drains and zone loss: PDB and topology spread. K8S-REL-003, K8S-REL-004.
- Limits on every container so one pod cannot starve a node. K8S-WL-008.
- Backpressure: queues with bounded depth, timeouts and retries with jitter, load shedding at the edge.
- State: which store is the bottleneck, how it scales (replicas, partitions), what happens when it is slow.
- Cache and CDN for hot reads. What is the hit rate target and the stampede protection?

## 6. Detection and response

- Audit logs from every cloud account land in one place and cannot be switched off by the workload's own role. EVT-AWS-003, EVT-AZ-001, EVT-GCP-002.
- Alerts for root login, console login without MFA and public grants. EVT-AWS-001/002, EVT-GCP-001.
- A named owner and a runbook for each alert.

## 7. Delivery

- Everything in IaC. Plans are scanned before apply. Image tags are pinned and signed.
- Rollback is a tested path.

## Worked example: the `api` sample

`samples/k8s/before/api.yaml` fails section 3 (no NetworkPolicy), section 5 (one replica, no probe, no limits) and section 2 (cluster-admin on a person). `samples/k8s/after/api.yaml` fixes all of them except the cluster-admin binding, which is left in on purpose so the report shows an open finding with an owner.
