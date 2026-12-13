"""Kubernetes manifest rules: workload hardening, RBAC, network and reliability."""
from __future__ import annotations

import glob
import os
from typing import Iterator

import yaml

from .model import Finding, rule

PRIV = rule("K8S-WL-001", "Container runs privileged", "high", "k8s", "workload",
            "Remove securityContext.privileged or set it to false.")
HOSTNS = rule("K8S-WL-002", "Pod shares the host network, PID or IPC namespace", "high", "k8s", "workload",
              "Remove hostNetwork, hostPID and hostIPC.")
ROOT = rule("K8S-WL-003", "Container may run as root", "medium", "k8s", "workload",
            "Set runAsNonRoot: true and a numeric runAsUser.")
PRIVESC = rule("K8S-WL-004", "Privilege escalation is not blocked", "medium", "k8s", "workload",
               "Set allowPrivilegeEscalation: false.")
ROFS = rule("K8S-WL-005", "Root filesystem is writable", "low", "k8s", "workload",
            "Set readOnlyRootFilesystem: true and mount emptyDir where needed.")
CAPS = rule("K8S-WL-006", "Dangerous Linux capability added", "high", "k8s", "workload",
            "Drop ALL capabilities and add back only what is required.")
TAG = rule("K8S-WL-007", "Image uses :latest or no tag", "medium", "k8s", "workload",
           "Pin an immutable tag or digest.")
LIMITS = rule("K8S-WL-008", "Container has no CPU or memory limits", "medium", "k8s", "reliability",
              "Set resources.requests and resources.limits.")
HOSTPATH = rule("K8S-WL-009", "Pod mounts a hostPath volume", "medium", "k8s", "workload",
                "Use a PersistentVolumeClaim, emptyDir or projected volume.")
SATOKEN = rule("K8S-WL-010", "Service account token is auto-mounted", "low", "k8s", "identity",
               "Set automountServiceAccountToken: false unless the pod calls the API.")
LB = rule("K8S-NET-001", "LoadBalancer Service has no source range limit", "medium", "k8s", "network",
          "Set loadBalancerSourceRanges or put the Service behind an ingress with WAF.")
NETPOL = rule("K8S-NET-002", "Namespace has workloads but no NetworkPolicy", "medium", "k8s", "network",
              "Add a default-deny NetworkPolicy and allow only required flows.")
CRB = rule("K8S-RBAC-001", "cluster-admin bound to a non-system subject", "high", "k8s", "identity",
           "Bind a narrower ClusterRole.")
WILD = rule("K8S-RBAC-002", "Role grants * on * resources", "high", "k8s", "identity",
            "List the exact verbs and resources needed.")
SPOF = rule("K8S-REL-001", "Single replica with no autoscaler", "medium", "k8s", "reliability",
            "Run at least 2 replicas or attach an HPA.")
PROBE = rule("K8S-REL-002", "Container has no readiness probe", "medium", "k8s", "reliability",
             "Add a readinessProbe so traffic only reaches ready pods.")
PDB = rule("K8S-REL-003", "Multi-replica workload has no PodDisruptionBudget", "low", "k8s", "reliability",
           "Add a PodDisruptionBudget so drains keep capacity.")
SPREAD = rule("K8S-REL-004", "Replicas are not spread across zones or nodes", "low", "k8s", "reliability",
              "Add topologySpreadConstraints or podAntiAffinity.")

WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}
BAD_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "ALL"}


def _podspec(doc: dict) -> tuple[dict, dict]:
    kind = doc["kind"]
    if kind == "Pod":
        return doc.get("spec", {}), doc.get("metadata", {})
    if kind == "CronJob":
        t = doc["spec"]["jobTemplate"]["spec"]["template"]
    else:
        t = doc.get("spec", {}).get("template", {})
    return t.get("spec", {}), t.get("metadata", {})


def _name(doc: dict) -> str:
    m = doc.get("metadata", {})
    return f"{doc['kind']}/{m.get('namespace', 'default')}/{m.get('name', '?')}"


def _selects(selector: dict, labels: dict) -> bool:
    match = (selector or {}).get("matchLabels") or {}
    return bool(match) and all(labels.get(k) == v for k, v in match.items())


def _workload(doc, hpas, pdbs) -> Iterator[tuple[str, str, str]]:
    spec, tmeta = _podspec(doc)
    res = _name(doc)
    ns = doc.get("metadata", {}).get("namespace", "default")
    psc = spec.get("securityContext", {}) or {}
    if spec.get("hostNetwork") or spec.get("hostPID") or spec.get("hostIPC"):
        yield HOSTNS, res, "host namespace sharing enabled"
    if any("hostPath" in v for v in spec.get("volumes", [])):
        yield HOSTPATH, res, "hostPath volume"
    if spec.get("automountServiceAccountToken") is not False:
        yield SATOKEN, res, "automountServiceAccountToken is not false"
    for c in spec.get("containers", []) + spec.get("initContainers", []):
        cn = f"{res}#{c.get('name')}"
        sc = c.get("securityContext", {}) or {}
        if sc.get("privileged"):
            yield PRIV, cn, "privileged: true"
        if not (sc.get("runAsNonRoot", psc.get("runAsNonRoot"))):
            yield ROOT, cn, "runAsNonRoot is not true"
        if sc.get("allowPrivilegeEscalation") is not False:
            yield PRIVESC, cn, "allowPrivilegeEscalation is not false"
        if sc.get("readOnlyRootFilesystem") is not True:
            yield ROFS, cn, "readOnlyRootFilesystem is not true"
        added = set((sc.get("capabilities") or {}).get("add") or []) & BAD_CAPS
        if added:
            yield CAPS, cn, "adds " + ", ".join(sorted(added))
        img = c.get("image", "")
        last = img.rsplit("/", 1)[-1]
        if "@sha256:" not in img and (":" not in last or last.endswith(":latest")):
            yield TAG, cn, f"image {img}"
        lim = (c.get("resources") or {}).get("limits") or {}
        if "cpu" not in lim or "memory" not in lim:
            yield LIMITS, cn, "limits.cpu or limits.memory missing"
        if doc["kind"] in ("Deployment", "StatefulSet") and "readinessProbe" not in c:
            yield PROBE, cn, "readinessProbe missing"
    if doc["kind"] in ("Deployment", "StatefulSet"):
        replicas = doc.get("spec", {}).get("replicas", 1)
        name = doc["metadata"]["name"]
        labels = tmeta.get("labels", {})
        scaled = any(h["ns"] == ns and h["target"] == name for h in hpas)
        if replicas < 2 and not scaled:
            yield SPOF, res, f"replicas = {replicas}"
        if replicas >= 2 or scaled:
            if not any(p["ns"] == ns and _selects(p["sel"], labels) for p in pdbs):
                yield PDB, res, "no matching PodDisruptionBudget"
            if not spec.get("topologySpreadConstraints") and not (spec.get("affinity") or {}).get("podAntiAffinity"):
                yield SPREAD, res, "no topology spread or anti-affinity"


def scan_docs(docs: list[dict], path: str = "") -> list[Finding]:
    docs = [d for d in docs if isinstance(d, dict) and "kind" in d]
    hpas = [{"ns": d["metadata"].get("namespace", "default"),
             "target": d["spec"]["scaleTargetRef"]["name"]}
            for d in docs if d["kind"] == "HorizontalPodAutoscaler"]
    pdbs = [{"ns": d["metadata"].get("namespace", "default"), "sel": d["spec"].get("selector", {})}
            for d in docs if d["kind"] == "PodDisruptionBudget"]
    policy_ns = {d["metadata"].get("namespace", "default") for d in docs if d["kind"] == "NetworkPolicy"}
    out: list[Finding] = []
    workload_ns: set[str] = set()
    for d in docs:
        kind = d["kind"]
        if kind in WORKLOADS:
            workload_ns.add(d.get("metadata", {}).get("namespace", "default"))
            out += [Finding(r, res, msg, path) for r, res, msg in _workload(d, hpas, pdbs)]
        elif kind == "Service" and d.get("spec", {}).get("type") == "LoadBalancer":
            if not d["spec"].get("loadBalancerSourceRanges"):
                out.append(Finding(LB, _name(d), "no loadBalancerSourceRanges", path))
        elif kind in ("ClusterRoleBinding", "RoleBinding"):
            if d.get("roleRef", {}).get("name") == "cluster-admin":
                for s in d.get("subjects", []):
                    if not str(s.get("name", "")).startswith("system:"):
                        out.append(Finding(CRB, _name(d), f"{s.get('kind')} {s.get('name')}", path))
        elif kind in ("Role", "ClusterRole"):
            for r in d.get("rules", []):
                if "*" in r.get("verbs", []) and "*" in r.get("resources", []):
                    out.append(Finding(WILD, _name(d), "verbs * on resources *", path))
                    break
    for ns in sorted(workload_ns - policy_ns):
        out.append(Finding(NETPOL, f"Namespace/{ns}", "no NetworkPolicy in scanned manifests", path))
    return out


def scan_dir(root: str) -> list[Finding]:
    out: list[Finding] = []
    files = sorted(glob.glob(os.path.join(root, "**", "*.y*ml"), recursive=True)) if os.path.isdir(root) else [root]
    for f in files:
        with open(f) as fh:
            out += scan_docs(list(yaml.safe_load_all(fh)), f)
    return out
