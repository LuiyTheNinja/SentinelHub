"""Ties alerts, policy and cloud actions together."""

import json
import logging
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from providers import ProviderError

from .alert import WazuhAlert
from .aws import AwsResponder, Skipped
from .policy import Decision, Policy

logger = logging.getLogger(__name__)

DONE = "done"
DRY_RUN = "dry-run"
SKIPPED = "skipped"
FAILED = "failed"


def _result(status: str, detail: str) -> Dict[str, str]:
    return {"status": status, "detail": detail}


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", value) or "unknown"


class WazuhResponder:
    """Applies a :class:`Policy` to Wazuh alerts.

    :param policy: the validated policy.
    :param app: ``SentinelHub`` instance used to write archives; created on
        demand with the policy's AWS profile and region when not given.
    :param aws: ``AwsResponder`` to use instead of building one.
    """

    def __init__(self, policy: Policy, app=None, aws: Optional[AwsResponder] = None):
        self.policy = policy
        self._app = app
        self._aws = aws

    @property
    def aws(self) -> AwsResponder:
        if self._aws is None:
            self._aws = AwsResponder(**self.policy.aws)
        return self._aws

    @property
    def app(self):
        if self._app is None:
            from sentinelhub import SentinelHub
            options = {
                key: self.policy.aws[key]
                for key in ("profile", "region") if self.policy.aws.get(key)
            }
            self._app = SentinelHub(provider_options={"aws": options})
        return self._app

    def evaluate(self, alert: WazuhAlert) -> Decision:
        return self.policy.evaluate(alert)

    def process(self, alert: WazuhAlert) -> Dict[str, Any]:
        """Evaluate one alert and carry out what the policy asks for.

        Every action is attempted even if an earlier one failed, so a broken
        SNS topic cannot prevent an isolation and the other way round. The
        returned report has ``ok`` set to False if anything failed.
        """
        decision = self.evaluate(alert)
        report = {
            "alert": alert.summary(),
            "matched_rules": list(decision.matched_rules),
            "dry_run": self.policy.dry_run,
            "instance_id": None,
            "actions": {},
            "ok": True,
        }
        if not decision.actions:
            return report

        resolve_error = None
        if decision.remediation:
            try:
                report["instance_id"] = self.aws.resolve_instance(alert)
            except ProviderError as exc:
                resolve_error = str(exc)

        for action in decision.actions:
            if action in decision.remediation:
                result = self._remediate(action, alert, report["instance_id"], resolve_error)
            elif action == "archive":
                result = self._guarded(self._archive, alert)
            else:
                result = self._guarded(self._notify, alert, report)
            report["actions"][action] = result
            if result["status"] == FAILED:
                report["ok"] = False
                logger.error("%s failed for alert %s: %s",
                             action, alert.alert_id, result["detail"])
        return report

    def restore(self, instance_id: str) -> Dict[str, str]:
        """Release an instance that was isolated earlier."""
        try:
            return _result(DONE, self.aws.restore(instance_id))
        except Skipped as exc:
            return _result(SKIPPED, str(exc))

    @staticmethod
    def _guarded(function, *args) -> Dict[str, str]:
        try:
            return _result(DONE, function(*args))
        except Skipped as exc:
            return _result(SKIPPED, str(exc))
        except (ProviderError, OSError, ValueError) as exc:
            return _result(FAILED, str(exc))

    def _remediate(self, action: str, alert: WazuhAlert, instance_id: Optional[str],
                   resolve_error: Optional[str]) -> Dict[str, str]:
        if instance_id is None:
            return _result(FAILED, resolve_error or (
                "could not tell which EC2 instance agent '%s' runs on"
                % alert.agent_name
            ))
        if self.policy.dry_run:
            result = self._guarded(self.aws.preview, action, instance_id)
            if result["status"] == DONE:
                result["status"] = DRY_RUN
            return result
        if action == "isolate":
            reason = alert.cve or "wazuh rule %s" % alert.rule_id
            return self._guarded(self.aws.isolate, instance_id, reason)
        return self._guarded(self.aws.stop, instance_id)

    def _archive(self, alert: WazuhAlert) -> str:
        now = datetime.now(timezone.utc)
        name = "%s/%s-%s.json" % (
            now.strftime("%Y/%m/%d"),
            _safe_name(alert.agent_name),
            _safe_name(alert.alert_id or uuid.uuid4().hex),
        )
        with tempfile.TemporaryDirectory(prefix="sentinelhub-") as workdir:
            path = os.path.join(workdir, "alert.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(alert.raw, handle, indent=2, sort_keys=True)
            written = []
            for location in self.policy.archive:
                target = location.rstrip("/") + "/" + name
                self.app.copy(path, target)
                written.append(target)
        return ", ".join(written)

    def _notify(self, alert: WazuhAlert, report: Dict[str, Any]) -> str:
        if alert.is_vulnerability:
            what = alert.cve
            if alert.cvss is not None:
                what += " (CVSS %.1f)" % alert.cvss
        else:
            what = "level %d: %s" % (alert.rule_level, alert.rule_description)
        prefix = "[SentinelHub]"
        if self.policy.dry_run and any(
                result["status"] == DRY_RUN for result in report["actions"].values()):
            prefix += " [dry run]"
        subject = "%s %s on %s" % (prefix, what, alert.agent_name or "unknown agent")

        message = dict(report)
        message.pop("ok", None)
        self.aws.notify(subject, message)
        return "published to %s" % self.aws.sns_topic_arn
