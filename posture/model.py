"""Shared types: rules, findings, severity ordering."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, asdict

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def sev_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    cloud: str  # aws | azure | gcp | k8s
    category: str  # network | data-protection | identity | logging | workload | reliability
    remediation: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    resource: str
    message: str
    path: str = ""

    @property
    def key(self) -> str:
        """Stable id so the same issue is recognised across scans."""
        return hashlib.sha1(f"{self.rule_id}|{self.resource}".encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["finding_id"] = self.key
        return d


RULES: dict[str, Rule] = {}


def rule(rule_id, title, severity, cloud, category, remediation) -> str:
    RULES[rule_id] = Rule(rule_id, title, severity, cloud, category, remediation)
    return rule_id
