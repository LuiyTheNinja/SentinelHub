"""Reading alerts produced by the Wazuh manager."""

import json
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple


def _dig(data: Any, *path: str) -> Any:
    """Follow ``path`` through nested dicts, returning None when it ends early."""
    for part in path:
        if not isinstance(data, dict):
            return None
        data = data.get(part)
    return data


def _to_score(value: Any) -> Optional[float]:
    """CVSS scores arrive as strings such as "7.100000"; empty means unknown."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0.0 <= score <= 10.0 else None


@dataclass(frozen=True)
class WazuhAlert:
    """The parts of a Wazuh alert that the response policy looks at."""

    alert_id: str
    timestamp: str
    rule_id: str
    rule_level: int
    rule_description: str
    rule_groups: Tuple[str, ...]
    agent_id: str
    agent_name: str
    agent_ip: str
    agent_labels: Dict[str, Any] = field(default_factory=dict)
    cve: Optional[str] = None
    cvss: Optional[float] = None
    severity: Optional[str] = None
    vulnerability_status: Optional[str] = None
    package: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def is_vulnerability(self) -> bool:
        return self.cve is not None

    @property
    def is_resolved(self) -> bool:
        """Wazuh also alerts when a vulnerability goes away (package updated)."""
        return (self.vulnerability_status or "").lower() == "solved"

    @property
    def effective_cvss(self) -> Optional[float]:
        """The score to compare against thresholds; None once it is resolved."""
        return None if self.is_resolved else self.cvss

    def label(self, key: str) -> Optional[str]:
        """Read an agent label, e.g. ``aws.instance-id``.

        Labels with dots show up nested in JSON alerts
        (``{"aws": {"instance-id": ...}}``) but a flat key is accepted too.
        """
        value = self.agent_labels.get(key)
        if value is None:
            value = _dig(self.agent_labels, *key.split("."))
        return value if isinstance(value, str) and value else None

    def summary(self) -> Dict[str, Any]:
        """Compact form used in notifications and reports."""
        summary = {
            "id": self.alert_id,
            "timestamp": self.timestamp,
            "rule": {
                "id": self.rule_id,
                "level": self.rule_level,
                "description": self.rule_description,
                "groups": list(self.rule_groups),
            },
            "agent": {"id": self.agent_id, "name": self.agent_name, "ip": self.agent_ip},
        }
        if self.is_vulnerability:
            summary["vulnerability"] = {
                "cve": self.cve,
                "cvss": self.cvss,
                "severity": self.severity,
                "status": self.vulnerability_status,
                "package": self.package,
            }
        return summary

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WazuhAlert":
        # Alerts read back from the indexer are wrapped in "_source".
        if isinstance(data, dict) and isinstance(data.get("_source"), dict):
            data = data["_source"]
        if not isinstance(data, dict) or not isinstance(data.get("rule"), dict):
            raise ValueError("not a Wazuh alert: no 'rule' object")

        rule = data["rule"]
        agent = data.get("agent") or {}
        vulnerability = _dig(data, "data", "vulnerability") or {}

        # Wazuh 4.8+ reports data.vulnerability.score.base, older versions
        # data.vulnerability.cvss.cvss3/cvss2.base_score.
        cvss = None
        for path in (("score", "base"), ("cvss", "cvss3", "base_score"),
                     ("cvss", "cvss2", "base_score")):
            cvss = _to_score(_dig(vulnerability, *path))
            if cvss is not None:
                break

        package = _dig(vulnerability, "package", "name")
        version = _dig(vulnerability, "package", "version")
        if package and version:
            package = "%s %s" % (package, version)

        try:
            level = int(rule.get("level", 0))
        except (TypeError, ValueError):
            raise ValueError("not a Wazuh alert: rule.level is not a number")

        labels = agent.get("labels")
        return cls(
            alert_id=str(data.get("id", "")),
            timestamp=str(data.get("timestamp", "")),
            rule_id=str(rule.get("id", "")),
            rule_level=level,
            rule_description=str(rule.get("description", "")),
            rule_groups=tuple(str(group) for group in rule.get("groups") or ()),
            agent_id=str(agent.get("id", "")),
            agent_name=str(agent.get("name", "")),
            agent_ip=str(agent.get("ip", "")),
            agent_labels=labels if isinstance(labels, dict) else {},
            cve=vulnerability.get("cve") or None,
            cvss=cvss,
            severity=vulnerability.get("severity") or None,
            vulnerability_status=vulnerability.get("status") or None,
            package=package or None,
            raw=data,
        )

    @classmethod
    def from_file(cls, path: str) -> "WazuhAlert":
        with open(path, "r", encoding="utf-8") as handle:
            try:
                data = json.load(handle)
            except ValueError as exc:
                raise ValueError("%s is not valid JSON: %s" % (path, exc))
        return cls.from_dict(data)
