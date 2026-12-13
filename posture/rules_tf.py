"""Terraform plan rules for AWS, Azure and GCP.

Input is the JSON from `terraform show -json plan.out`. Each resource's planned
values live in resource_changes[].change.after.
"""
from __future__ import annotations

import json
from typing import Iterator

from .model import Finding, rule

WORLD = {"0.0.0.0/0", "::/0", "*", "Internet", "any"}
ADMIN_PORTS = {22, 3389}

# AWS
S3_PAB = rule("AWS-S3-001", "S3 public access block is not fully enabled", "high", "aws", "data-protection",
              "Set all four block_public_* / restrict_public_buckets flags to true.")
S3_ACL = rule("AWS-S3-002", "S3 bucket ACL grants public access", "high", "aws", "data-protection",
              "Use acl = private and grant access through IAM or bucket policy.")
AWS_SG = rule("AWS-NET-001", "Security group opens SSH, RDP or all ports to the internet", "high", "aws", "network",
              "Restrict the source CIDR to a bastion, VPN or SSM Session Manager.")
RDS_ENC = rule("AWS-RDS-001", "RDS storage is not encrypted", "high", "aws", "data-protection",
               "Set storage_encrypted = true with a KMS key.")
RDS_PUB = rule("AWS-RDS-002", "RDS instance is publicly accessible", "high", "aws", "network",
               "Set publicly_accessible = false and use private subnets.")
EBS_ENC = rule("AWS-EBS-001", "EBS volume is not encrypted", "medium", "aws", "data-protection",
               "Set encrypted = true or enable account-level default EBS encryption.")
IAM_STAR = rule("AWS-IAM-001", "IAM policy allows all actions on all resources", "high", "aws", "identity",
                "Scope Action and Resource to what the workload needs.")
TRAIL = rule("AWS-LOG-001", "CloudTrail is not multi-region or has no log file validation", "medium", "aws", "logging",
             "Set is_multi_region_trail = true and enable_log_file_validation = true.")

# Azure
STG_PUB = rule("AZ-STG-001", "Storage account allows public blob access", "high", "azure", "data-protection",
               "Set allow_nested_items_to_be_public = false.")
STG_HTTPS = rule("AZ-STG-002", "Storage account allows plain HTTP", "high", "azure", "data-protection",
                 "Set https_traffic_only_enabled = true.")
STG_TLS = rule("AZ-STG-003", "Storage account minimum TLS is below 1.2", "medium", "azure", "data-protection",
               "Set min_tls_version = \"TLS1_2\".")
AZ_NSG = rule("AZ-NET-001", "NSG rule opens SSH, RDP or all ports to the internet", "high", "azure", "network",
              "Restrict source_address_prefix or use Bastion / just-in-time access.")
KV_PURGE = rule("AZ-KV-001", "Key Vault has purge protection off", "medium", "azure", "data-protection",
                "Set purge_protection_enabled = true.")
AKS_RBAC = rule("AZ-AKS-001", "AKS Kubernetes RBAC is disabled", "high", "azure", "identity",
                "Set role_based_access_control_enabled = true.")
AKS_NP = rule("AZ-AKS-002", "AKS cluster has no network policy engine", "medium", "azure", "network",
              "Set network_profile.network_policy to azure or calico.")
SQL_PUB = rule("AZ-SQL-001", "Azure SQL server allows public network access", "medium", "azure", "network",
               "Set public_network_access_enabled = false and use private endpoints.")

# GCP
FW = rule("GCP-NET-001", "Firewall opens SSH, RDP or all ports to the internet", "high", "gcp", "network",
          "Narrow source_ranges or use IAP TCP forwarding.")
GCS_UBLA = rule("GCP-GCS-001", "Bucket does not use uniform bucket-level access", "medium", "gcp", "identity",
                "Set uniform_bucket_level_access = true.")
GCS_PAP = rule("GCP-GCS-002", "Bucket public access prevention is not enforced", "medium", "gcp", "data-protection",
               "Set public_access_prevention = \"enforced\".")
GCP_IAM = rule("GCP-IAM-001", "IAM grant to allUsers or allAuthenticatedUsers", "high", "gcp", "identity",
               "Grant to specific identities or groups.")
SQL_NET = rule("GCP-SQL-001", "Cloud SQL authorizes 0.0.0.0/0", "high", "gcp", "network",
               "Remove the open authorized network and use private IP.")
GKE_ABAC = rule("GCP-GKE-001", "GKE legacy ABAC is enabled", "high", "gcp", "identity",
                "Set enable_legacy_abac = false.")
GKE_PRIV = rule("GCP-GKE-002", "GKE nodes are not private", "medium", "gcp", "network",
                "Add private_cluster_config with enable_private_nodes = true.")


def _one(v):
    """Terraform JSON wraps single nested blocks in a one-item list."""
    if isinstance(v, list):
        return v[0] if v else {}
    return v or {}


def _list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _ports(lo, hi) -> set[int]:
    try:
        return set(range(int(lo), int(hi) + 1)) if int(hi) - int(lo) < 70000 else set()
    except (TypeError, ValueError):
        return set()


def _exposes(lo, hi, proto) -> bool:
    if str(proto) in ("-1", "all", "*", "Any"):
        return True
    p = _ports(lo, hi)
    return bool(p & ADMIN_PORTS) or (int(lo or 0) == 0 and int(hi or 0) >= 65535)


def _aws_sg(addr, after) -> Iterator[tuple[str, str]]:
    for r in _list(after.get("ingress")):
        cidrs = _list(r.get("cidr_blocks")) + _list(r.get("ipv6_cidr_blocks"))
        if WORLD & set(cidrs) and _exposes(r.get("from_port"), r.get("to_port"), r.get("protocol")):
            yield AWS_SG, f"ingress {r.get('from_port')}-{r.get('to_port')} from {sorted(WORLD & set(cidrs))[0]}"


def _aws_sg_rule(addr, after):
    if after.get("type") != "ingress":
        return
    cidrs = set(_list(after.get("cidr_blocks")) + _list(after.get("ipv6_cidr_blocks")))
    if WORLD & cidrs and _exposes(after.get("from_port"), after.get("to_port"), after.get("protocol")):
        yield AWS_SG, "ingress rule open to the internet"


def _aws_vpc_sg_rule(addr, after):
    cidr = after.get("cidr_ipv4") or after.get("cidr_ipv6")
    if cidr in WORLD and _exposes(after.get("from_port"), after.get("to_port"), after.get("ip_protocol")):
        yield AWS_SG, "ingress rule open to the internet"


def _aws_pab(addr, after):
    keys = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    off = [k for k in keys if after.get(k) is not True]
    if off:
        yield S3_PAB, "not enabled: " + ", ".join(off)


def _aws_acl(addr, after):
    if after.get("acl") in ("public-read", "public-read-write", "authenticated-read"):
        yield S3_ACL, f"acl = {after['acl']}"


def _aws_rds(addr, after):
    if after.get("storage_encrypted") is not True:
        yield RDS_ENC, "storage_encrypted is not true"
    if after.get("publicly_accessible") is True:
        yield RDS_PUB, "publicly_accessible = true"


def _aws_ebs(addr, after):
    if after.get("encrypted") is not True:
        yield EBS_ENC, "encrypted is not true"


def _aws_iam(addr, after):
    try:
        doc = json.loads(after.get("policy") or "{}")
    except (TypeError, ValueError):
        return
    for st in _list(doc.get("Statement")):
        if st.get("Effect") == "Allow" and "*" in _list(st.get("Action")) and "*" in _list(st.get("Resource")):
            yield IAM_STAR, "Action * on Resource *"
            return


def _aws_trail(addr, after):
    if after.get("is_multi_region_trail") is not True or after.get("enable_log_file_validation") is not True:
        yield TRAIL, "multi-region or log file validation is off"


def _az_storage(addr, after):
    if after.get("allow_nested_items_to_be_public") is True:
        yield STG_PUB, "allow_nested_items_to_be_public = true"
    https = after.get("https_traffic_only_enabled", after.get("enable_https_traffic_only"))
    if https is False:
        yield STG_HTTPS, "https_traffic_only_enabled = false"
    if after.get("min_tls_version") in ("TLS1_0", "TLS1_1"):
        yield STG_TLS, f"min_tls_version = {after['min_tls_version']}"


def _nsg_rule_hits(r) -> bool:
    if str(r.get("direction")).lower() != "inbound" or str(r.get("access")).lower() != "allow":
        return False
    src = set(_list(r.get("source_address_prefix")) + _list(r.get("source_address_prefixes")))
    if not (WORLD & src):
        return False
    dst = _list(r.get("destination_port_range")) + _list(r.get("destination_port_ranges"))
    for d in dst:
        d = str(d)
        if d == "*":
            return True
        lo, _, hi = d.partition("-")
        if _ports(lo, hi or lo) & ADMIN_PORTS:
            return True
    return False


def _az_nsg_rule(addr, after):
    if _nsg_rule_hits(after):
        yield AZ_NSG, f"inbound allow from internet to {after.get('destination_port_range')}"


def _az_nsg(addr, after):
    for r in _list(after.get("security_rule")):
        if _nsg_rule_hits(r):
            yield AZ_NSG, f"rule {r.get('name')} open to the internet"


def _az_kv(addr, after):
    if after.get("purge_protection_enabled") is not True:
        yield KV_PURGE, "purge_protection_enabled is not true"


def _az_aks(addr, after):
    if after.get("role_based_access_control_enabled") is False:
        yield AKS_RBAC, "role_based_access_control_enabled = false"
    if not _one(after.get("network_profile")).get("network_policy"):
        yield AKS_NP, "network_profile.network_policy is not set"


def _az_sql(addr, after):
    if after.get("public_network_access_enabled", True) is True:
        yield SQL_PUB, "public_network_access_enabled = true"


def _gcp_fw(addr, after):
    if str(after.get("direction", "INGRESS")).upper() != "INGRESS" or after.get("disabled") is True:
        return
    if not (WORLD & set(_list(after.get("source_ranges")))):
        return
    for a in _list(after.get("allow")):
        proto = str(a.get("protocol", "")).lower()
        ports = _list(a.get("ports"))
        if proto == "all" or (proto in ("tcp", "udp") and not ports):
            yield FW, "allows all ports from the internet"
            return
        for p in ports:
            lo, _, hi = str(p).partition("-")
            if _ports(lo, hi or lo) & ADMIN_PORTS:
                yield FW, f"allows {proto}/{p} from the internet"
                return


def _gcp_bucket(addr, after):
    if after.get("uniform_bucket_level_access") is not True:
        yield GCS_UBLA, "uniform_bucket_level_access is not true"
    if after.get("public_access_prevention") != "enforced":
        yield GCS_PAP, "public_access_prevention is not enforced"


def _gcp_iam(addr, after):
    members = _list(after.get("member")) + _list(after.get("members"))
    bad = [m for m in members if m in ("allUsers", "allAuthenticatedUsers")]
    if bad:
        yield GCP_IAM, f"granted to {bad[0]}"


def _gcp_sql(addr, after):
    cfg = _one(_one(after.get("settings")).get("ip_configuration"))
    for n in _list(cfg.get("authorized_networks")):
        if n.get("value") == "0.0.0.0/0":
            yield SQL_NET, "authorized network 0.0.0.0/0"
            return


def _gcp_gke(addr, after):
    if after.get("enable_legacy_abac") is True:
        yield GKE_ABAC, "enable_legacy_abac = true"
    if not _one(after.get("private_cluster_config")).get("enable_private_nodes"):
        yield GKE_PRIV, "enable_private_nodes is not true"


CHECKS = {
    "aws_security_group": _aws_sg,
    "aws_security_group_rule": _aws_sg_rule,
    "aws_vpc_security_group_ingress_rule": _aws_vpc_sg_rule,
    "aws_s3_bucket_public_access_block": _aws_pab,
    "aws_s3_bucket_acl": _aws_acl,
    "aws_db_instance": _aws_rds,
    "aws_ebs_volume": _aws_ebs,
    "aws_iam_policy": _aws_iam,
    "aws_iam_role_policy": _aws_iam,
    "aws_iam_user_policy": _aws_iam,
    "aws_cloudtrail": _aws_trail,
    "azurerm_storage_account": _az_storage,
    "azurerm_network_security_rule": _az_nsg_rule,
    "azurerm_network_security_group": _az_nsg,
    "azurerm_key_vault": _az_kv,
    "azurerm_kubernetes_cluster": _az_aks,
    "azurerm_mssql_server": _az_sql,
    "google_compute_firewall": _gcp_fw,
    "google_storage_bucket": _gcp_bucket,
    "google_sql_database_instance": _gcp_sql,
    "google_container_cluster": _gcp_gke,
}


def scan_plan(plan: dict, path: str = "") -> list[Finding]:
    out: list[Finding] = []
    for rc in plan.get("resource_changes", []):
        change = rc.get("change", {})
        if change.get("actions") == ["delete"]:
            continue
        after = change.get("after") or {}
        rtype, addr = rc.get("type", ""), rc.get("address", "")
        fn = CHECKS.get(rtype)
        if fn is None and rtype.startswith("google_") and "_iam_" in rtype:
            fn = _gcp_iam
        if fn is None:
            continue
        for rid, msg in fn(addr, after):
            out.append(Finding(rid, addr, msg, path))
    return out


def scan_file(path: str) -> list[Finding]:
    with open(path) as fh:
        return scan_plan(json.load(fh), path)
