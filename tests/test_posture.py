import json
import sqlite3

from posture import etl, report, rules_k8s, rules_tf
from posture.cli import main
from posture.model import Finding


def plan(*rcs):
    return {"resource_changes": [{"address": f"{t}.x", "type": t, "change": {"actions": ["create"], "after": a}}
                                 for t, a in rcs]}


def ids(findings):
    return sorted(f.rule_id for f in findings)


def test_sg_world_ssh_flagged_but_443_is_not():
    p = plan(("aws_security_group", {"ingress": [
        {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]},
        {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}))
    assert ids(rules_tf.scan_plan(p)) == ["AWS-NET-001"]


def test_sg_all_protocols_world_flagged():
    p = plan(("aws_security_group", {"ingress": [
        {"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}]}))
    assert ids(rules_tf.scan_plan(p)) == ["AWS-NET-001"]


def test_deleted_resources_are_ignored():
    p = {"resource_changes": [{"address": "a", "type": "aws_ebs_volume",
                               "change": {"actions": ["delete"], "after": None}}]}
    assert rules_tf.scan_plan(p) == []


def test_iam_star_only_when_both_star():
    bad = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    ok = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::b"}]})
    assert ids(rules_tf.scan_plan(plan(("aws_iam_policy", {"policy": bad})))) == ["AWS-IAM-001"]
    assert rules_tf.scan_plan(plan(("aws_iam_policy", {"policy": ok}))) == []


def test_azure_nsg_private_source_is_fine():
    rule = {"name": "r", "direction": "Inbound", "access": "Allow", "source_address_prefix": "10.0.0.0/8",
            "destination_port_range": "3389"}
    assert rules_tf.scan_plan(plan(("azurerm_network_security_group", {"security_rule": [rule]}))) == []
    rule["source_address_prefix"] = "*"
    assert ids(rules_tf.scan_plan(plan(("azurerm_network_security_group", {"security_rule": [rule]})))) == ["AZ-NET-001"]


def test_gcp_any_iam_resource_with_allusers():
    p = plan(("google_project_iam_member", {"member": "allAuthenticatedUsers"}))
    assert ids(rules_tf.scan_plan(p)) == ["GCP-IAM-001"]


def test_gcp_firewall_scoped_range_ok():
    p = plan(("google_compute_firewall", {"direction": "INGRESS", "source_ranges": ["10.0.0.0/8"],
                                          "allow": [{"protocol": "tcp", "ports": ["22"]}]}))
    assert rules_tf.scan_plan(p) == []


def test_k8s_hardened_deployment_has_only_expected_findings():
    found = rules_k8s.scan_dir("samples/k8s/after")
    assert ids(found) == ["K8S-RBAC-001"]


def test_k8s_insecure_sample_covers_workload_net_rbac_reliability():
    got = {f.rule_id for f in rules_k8s.scan_dir("samples/k8s/before")}
    assert {"K8S-WL-001", "K8S-WL-002", "K8S-WL-007", "K8S-NET-001", "K8S-NET-002",
            "K8S-RBAC-001", "K8S-REL-001", "K8S-REL-002"} <= got


def test_image_with_registry_port_and_no_tag_is_flagged():
    doc = {"kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [{"name": "c", "image": "reg:5000/app"}]}}
    assert "K8S-WL-007" in ids(rules_k8s.scan_docs([doc]))
    doc["spec"]["containers"][0]["image"] = "reg:5000/app:1.2"
    assert "K8S-WL-007" not in ids(rules_k8s.scan_docs([doc]))


def test_finding_key_is_stable():
    assert Finding("A", "r", "m1").key == Finding("A", "r", "m2").key


def fresh():
    return etl.connect(":memory:")


def test_lifecycle_open_close_and_idempotent():
    con = fresh()
    a, b = Finding("AWS-EBS-001", "ebs.a", "x"), Finding("AWS-EBS-001", "ebs.b", "x")
    assert etl.load_findings(con, [a, b], "s1", "2026-01-01T00:00:00Z", "src")["opened"] == 2
    r = etl.load_findings(con, [b], "s2", "2026-01-01T10:00:00Z", "src")
    assert (r["closed"], r["kept"]) == (1, 1)
    assert etl.load_findings(con, [b], "s2", "2026-01-02T00:00:00Z", "src")["skipped"] is True
    k = report.kpis(con)
    assert k["open_total"] == 1 and k["closed"] == 1 and k["mean_hours_to_fix"] == 10.0


def test_other_sources_are_not_closed():
    con = fresh()
    f = Finding("AWS-EBS-001", "ebs.a", "x")
    etl.load_findings(con, [f], "s1", "2026-01-01T00:00:00Z", "terraform")
    etl.load_findings(con, [], "s2", "2026-01-02T00:00:00Z", "k8s")
    assert report.kpis(con)["open_total"] == 1


def test_regression_reopens():
    con = fresh()
    f = Finding("AWS-EBS-001", "ebs.a", "x")
    etl.load_findings(con, [f], "s1", "2026-01-01T00:00:00Z", "s")
    etl.load_findings(con, [], "s2", "2026-01-02T00:00:00Z", "s")
    etl.load_findings(con, [f], "s3", "2026-01-03T00:00:00Z", "s")
    assert report.kpis(con)["open_total"] == 1


def test_events_dedupe():
    con = fresh()
    line = json.dumps({"event_id": "e1", "ts": "t", "cloud": "aws", "rule_id": "EVT-AWS-001", "severity": "critical"})
    assert etl.load_events(con, [line, line]) == 1


def test_code_quality_shape():
    cq = report.code_quality([Finding("AWS-EBS-001", "ebs.a", "m", "plan.json")])
    assert cq[0]["severity"] == "major" and cq[0]["location"]["path"] == "plan.json" and cq[0]["fingerprint"]


def test_gate_exit_codes(tmp_path):
    args = ["scan", "--terraform", "samples/terraform/plan-before.json"]
    assert main(args + ["--fail-on", "high"]) == 1
    assert main(["scan", "--terraform", "samples/terraform/plan-after.json", "--fail-on", "critical"]) == 0
