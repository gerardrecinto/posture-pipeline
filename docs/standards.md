# Security standards

Each standard is enforced by a rule, so the document and the pipeline cannot drift apart. `posture scan` prints the rule id next to every finding.

## Network

| Standard | Rules |
|---|---|
| No SSH, RDP or all-port ingress from the internet. Use a VPN, bastion, SSM, Azure Bastion or IAP. | AWS-NET-001, AZ-NET-001, GCP-NET-001 |
| Public load balancers set a source range or sit behind a WAF. | K8S-NET-001 |
| Every namespace with workloads has a default-deny NetworkPolicy. | K8S-NET-002, AZ-AKS-002 |
| Databases are not reachable from the internet. | AWS-RDS-002, AZ-SQL-001, GCP-SQL-001 |

## Data protection

| Standard | Rules |
|---|---|
| Object storage blocks public access at the account or bucket level. | AWS-S3-001, AWS-S3-002, AZ-STG-001, GCP-GCS-002 |
| Data at rest is encrypted. | AWS-RDS-001, AWS-EBS-001 |
| TLS 1.2 or newer, HTTPS only. | AZ-STG-002, AZ-STG-003 |
| Key stores cannot be purged by accident. | AZ-KV-001 |

## Identity

| Standard | Rules |
|---|---|
| No `Action: *` on `Resource: *`. | AWS-IAM-001 |
| No grants to `allUsers` or `allAuthenticatedUsers`. | GCP-IAM-001 |
| Bucket access is controlled by IAM only. | GCP-GCS-001 |
| Kubernetes RBAC is on; `cluster-admin` is not bound to people by default. | AZ-AKS-001, GCP-GKE-001, K8S-RBAC-001, K8S-RBAC-002 |

## Logging

| Standard | Rules |
|---|---|
| CloudTrail is multi-region with log file validation. | AWS-LOG-001 |
| Nobody stops logging unnoticed. Runtime detection fires on trail, diagnostic setting and sink changes. | EVT-AWS-003, EVT-AZ-001, EVT-GCP-002 |

## Workloads

| Standard | Rules |
|---|---|
| No privileged containers, host namespaces or hostPath mounts. | K8S-WL-001, K8S-WL-002, K8S-WL-009 |
| Run as non-root, no privilege escalation, read-only root filesystem, drop capabilities. | K8S-WL-003 to K8S-WL-006 |
| Images are pinned to a tag or digest, never `latest`. | K8S-WL-007 |
| Pods do not mount a service account token unless they call the API. | K8S-WL-010 |

## Reliability for high-traffic services

| Standard | Rules |
|---|---|
| Resource limits on every container. | K8S-WL-008 |
| At least two replicas or an HPA. | K8S-REL-001 |
| Readiness probes gate traffic. | K8S-REL-002 |
| A PodDisruptionBudget protects capacity during node drains. | K8S-REL-003 |
| Replicas spread across zones or nodes. | K8S-REL-004 |

## Exceptions

A finding that cannot be fixed gets a time-boxed exception with an owner and a reason. The warehouse keeps it open and visible, so an exception never turns into silence. The pipeline does not support inline suppression comments on purpose.

## Severity and gates

| Severity | Merge request | Fix target |
|---|---|---|
| critical | blocked | same day |
| high | blocked in production paths, warned elsewhere | 7 days |
| medium | warned | 30 days |
| low | listed | next planned change |

The sample pipelines gate at `critical` so the demo data passes. Production repos should gate at `high` with `--fail-on high`.
