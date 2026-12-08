"""``sentinelhub.py wazuh ...`` commands."""

import argparse
import json
import os

from .alert import WazuhAlert
from .engine import FAILED, WazuhResponder
from .policy import Policy, PolicyError, describe

ENV_POLICY = "SENTINELHUB_WAZUH_POLICY"


def add_parser(commands) -> None:
    """Register the ``wazuh`` command on the main parser."""
    wazuh = commands.add_parser(
        'wazuh', help='Respond to Wazuh alerts (notify, archive, isolate, stop)')
    actions = wazuh.add_subparsers(dest='wazuh_command', metavar='ACTION')
    actions.required = True

    def policy_option(parser):
        parser.add_argument(
            '--policy', metavar='FILE', default=os.environ.get(ENV_POLICY),
            help='Policy file (default: $%s)' % ENV_POLICY)

    evaluate = actions.add_parser(
        'evaluate', help='Show what the policy would do for an alert, without doing it')
    evaluate.add_argument('alert', metavar='ALERT_FILE')
    policy_option(evaluate)

    process = actions.add_parser('process', help='Apply the policy to an alert')
    process.add_argument('alert', metavar='ALERT_FILE')
    policy_option(process)

    restore = actions.add_parser(
        'restore', help='Give an isolated instance its security groups back')
    restore.add_argument('instance_id', metavar='INSTANCE_ID')
    policy_option(restore)


def run(args: argparse.Namespace) -> int:
    """Run a ``wazuh`` command and return the exit code."""
    if not args.policy:
        raise PolicyError("no policy file given, use --policy or set %s" % ENV_POLICY)
    policy = Policy.from_file(args.policy)

    if args.wazuh_command == 'restore':
        result = WazuhResponder(policy).restore(args.instance_id)
        print("%s: %s" % (result["status"], result["detail"]))
        return 0

    alert = WazuhAlert.from_file(args.alert)
    if args.wazuh_command == 'evaluate':
        decision = policy.evaluate(alert)
        for line in describe(policy):
            print(line)
        print()
        print(json.dumps(alert.summary(), indent=2))
        print()
        print("matched rules: %s" % (", ".join(decision.matched_rules) or "none"))
        print("actions:       %s" % (", ".join(decision.actions) or "none"))
        return 0

    report = WazuhResponder(policy).process(alert)
    print(json.dumps(report, indent=2, default=str))
    failed = any(r["status"] == FAILED for r in report["actions"].values())
    return 1 if failed else 0
