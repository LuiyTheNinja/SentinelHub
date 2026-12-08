"""Respond to Wazuh alerts in the cloud.

A policy file maps alert severity (CVSS score for vulnerability alerts,
Wazuh rule level for everything else) to actions: notify through SNS,
archive the alert to object storage, isolate or stop the EC2 instance the
agent runs on.
"""

from .alert import WazuhAlert
from .aws import AwsResponder
from .engine import WazuhResponder
from .policy import ACTIONS, Decision, Policy, PolicyError, Rule

__all__ = [
    "ACTIONS",
    "AwsResponder",
    "Decision",
    "Policy",
    "PolicyError",
    "Rule",
    "WazuhAlert",
    "WazuhResponder",
]
