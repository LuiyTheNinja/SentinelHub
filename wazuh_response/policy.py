"""Response policy: which alerts trigger which actions."""

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from providers import parse_location

from .alert import WazuhAlert

# Order matters: this is the order actions are carried out in. Remediation
# runs first so the notification can report how it went.
ACTIONS = ("isolate", "stop", "archive", "notify")
REMEDIATION_ACTIONS = ("isolate", "stop")

MAX_CVSS = 10.0
MAX_LEVEL = 15  # Wazuh rule levels go from 0 to 15

_RULE_KEYS = {"name", "min_cvss", "min_level", "groups", "actions"}
_AWS_KEYS = {
    "region", "profile", "sns_topic_arn", "quarantine_security_group",
    "instance_id_label", "resolve_by_private_ip", "protected_tag",
}
_TOP_KEYS = {"dry_run", "aws", "archive", "rules"}


class PolicyError(ValueError):
    """The policy file is missing something or contains a mistake."""


def _unknown_keys(section: str, data: Dict[str, Any], allowed: set) -> None:
    # A typo such as "min_cvs" would otherwise be ignored and leave a rule
    # with fewer conditions than intended.
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise PolicyError("%s: unknown setting(s): %s" % (section, ", ".join(unknown)))


def _number(section: str, name: str, value: Any, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyError("%s: %s must be a number" % (section, name))
    if not 0 <= value <= maximum:
        raise PolicyError("%s: %s must be between 0 and %g" % (section, name, maximum))
    return value


@dataclass(frozen=True)
class Rule:
    """One threshold. Every condition that is set has to hold."""

    name: str
    actions: Tuple[str, ...]
    min_cvss: Optional[float] = None
    min_level: Optional[int] = None
    groups: Tuple[str, ...] = ()

    def matches(self, alert: WazuhAlert) -> bool:
        if self.min_cvss is not None:
            score = alert.effective_cvss
            if score is None or score < self.min_cvss:
                return False
        if self.min_level is not None and alert.rule_level < self.min_level:
            return False
        if self.groups and not set(self.groups) & set(alert.rule_groups):
            return False
        return True

    @classmethod
    def from_dict(cls, index: int, data: Any) -> "Rule":
        section = "rules[%d]" % index
        if not isinstance(data, dict):
            raise PolicyError("%s: must be an object" % section)
        _unknown_keys(section, data, _RULE_KEYS)
        name = str(data.get("name") or "rule-%d" % index)
        section = "rule '%s'" % name

        actions = data.get("actions")
        if not isinstance(actions, list) or not actions:
            raise PolicyError("%s: actions must be a non-empty list" % section)
        for action in actions:
            if action not in ACTIONS:
                raise PolicyError(
                    "%s: unknown action '%s' (expected: %s)"
                    % (section, action, ", ".join(ACTIONS))
                )

        min_cvss = data.get("min_cvss")
        if min_cvss is not None:
            min_cvss = float(_number(section, "min_cvss", min_cvss, MAX_CVSS))
        min_level = data.get("min_level")
        if min_level is not None:
            _number(section, "min_level", min_level, MAX_LEVEL)
            if int(min_level) != min_level:
                raise PolicyError("%s: min_level must be a whole number" % section)
            min_level = int(min_level)

        groups = data.get("groups") or []
        if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
            raise PolicyError("%s: groups must be a list of strings" % section)

        if min_cvss is None and min_level is None and not groups:
            raise PolicyError(
                "%s: needs at least one of min_cvss, min_level or groups, "
                "otherwise it would match every alert" % section
            )
        return cls(name=name, actions=tuple(actions), min_cvss=min_cvss,
                   min_level=min_level, groups=tuple(groups))


@dataclass(frozen=True)
class Decision:
    """What the policy says should happen for one alert."""

    alert: WazuhAlert
    matched_rules: Tuple[str, ...]
    actions: Tuple[str, ...]

    @property
    def remediation(self) -> Tuple[str, ...]:
        return tuple(a for a in self.actions if a in REMEDIATION_ACTIONS)


@dataclass(frozen=True)
class Policy:
    """A validated policy file.

    ``dry_run`` is on unless the file turns it off: isolate and stop are then
    only reported, never carried out.
    """

    rules: Tuple[Rule, ...]
    dry_run: bool = True
    aws: Dict[str, Any] = field(default_factory=dict)
    archive: Tuple[str, ...] = ()

    def evaluate(self, alert: WazuhAlert) -> Decision:
        """Collect the actions of every rule the alert matches."""
        matched = [rule for rule in self.rules if rule.matches(alert)]
        wanted = {action for rule in matched for action in rule.actions}
        return Decision(
            alert=alert,
            matched_rules=tuple(rule.name for rule in matched),
            actions=tuple(action for action in ACTIONS if action in wanted),
        )

    @classmethod
    def from_dict(cls, data: Any) -> "Policy":
        if not isinstance(data, dict):
            raise PolicyError("policy must be a JSON object")
        _unknown_keys("policy", data, _TOP_KEYS)

        dry_run = data.get("dry_run", True)
        if not isinstance(dry_run, bool):
            raise PolicyError("policy: dry_run must be true or false")

        aws = data.get("aws") or {}
        if not isinstance(aws, dict):
            raise PolicyError("policy: aws must be an object")
        _unknown_keys("aws", aws, _AWS_KEYS)

        archive = data.get("archive") or []
        if isinstance(archive, str):
            archive = [archive]
        if not isinstance(archive, list):
            raise PolicyError("policy: archive must be a location or a list of locations")
        for location in archive:
            if not isinstance(location, str):
                raise PolicyError("archive: locations must be strings")
            try:
                parsed = parse_location(location)
            except ValueError as exc:
                raise PolicyError("archive: %s" % exc)
            if parsed.is_local or not parsed.container:
                raise PolicyError(
                    "archive: '%s' must be a cloud location such as "
                    "s3://bucket/prefix/" % location
                )

        raw_rules = data.get("rules")
        if not isinstance(raw_rules, list) or not raw_rules:
            raise PolicyError("policy: rules must be a non-empty list")
        rules = tuple(Rule.from_dict(i, rule) for i, rule in enumerate(raw_rules))
        names = [rule.name for rule in rules]
        if len(set(names)) != len(names):
            raise PolicyError("policy: rule names must be unique")

        used = {action for rule in rules for action in rule.actions}
        if "notify" in used and not aws.get("sns_topic_arn"):
            raise PolicyError("policy: the notify action needs aws.sns_topic_arn")
        if "archive" in used and not archive:
            raise PolicyError("policy: the archive action needs an archive location")

        return cls(rules=rules, dry_run=dry_run, aws=dict(aws), archive=tuple(archive))

    @classmethod
    def from_file(cls, path: str) -> "Policy":
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except OSError as exc:
            raise PolicyError("cannot read policy file %s: %s" % (path, exc.strerror))
        except ValueError as exc:
            raise PolicyError("%s is not valid JSON: %s" % (path, exc))
        return cls.from_dict(data)


def describe(policy: Policy) -> List[str]:
    """Human readable lines describing a policy, for logs."""
    lines = ["remediation: %s" % ("dry run" if policy.dry_run else "enforced")]
    for rule in policy.rules:
        conditions = []
        if rule.min_cvss is not None:
            conditions.append("CVSS >= %g" % rule.min_cvss)
        if rule.min_level is not None:
            conditions.append("level >= %d" % rule.min_level)
        if rule.groups:
            conditions.append("group in (%s)" % ", ".join(rule.groups))
        lines.append("%s: %s -> %s" % (
            rule.name, " and ".join(conditions), ", ".join(rule.actions)))
    return lines
