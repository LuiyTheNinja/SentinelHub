# test_wazuh_response.py
"""
Tests for the Wazuh alert response.

Alert parsing and policy tests need nothing installed. The AWS tests run
against moto's in-memory EC2, SNS, SQS and S3. The script that the Wazuh
manager calls is tested in test_wazuh_integration.py.
"""

import contextlib
import copy
import io
import json
import os
import shutil
import tempfile
import unittest
import warnings
from unittest import mock

try:
    import boto3
    from moto import mock_aws
except ImportError:
    boto3 = None

from providers import MissingDependencyError, ObjectNotFoundError, ProviderError
from sentinelhub import main
from wazuh_response import Policy, PolicyError, WazuhAlert, WazuhResponder
from wazuh_response.policy import describe

HERE = os.path.dirname(os.path.abspath(__file__))

INSTANCE_ID_LABEL = "i-0123456789abcdef0"

# Shaped like the alerts of the Wazuh 4.8+ vulnerability scanner.
VULNERABILITY_ALERT = {
    "timestamp": "2026-12-08T10:00:00.000+0000",
    "rule": {
        "level": 13,
        "description": "CVE-2024-3094 affects xz-utils",
        "id": "23506",
        "groups": ["vulnerability-detector"],
    },
    "agent": {
        "id": "003",
        "name": "web-01",
        "ip": "10.0.1.64",
        "labels": {"aws": {"instance-id": INSTANCE_ID_LABEL}},
    },
    "manager": {"name": "wazuh-manager"},
    "id": "1733652000.7029312",
    "data": {
        "vulnerability": {
            "cve": "CVE-2024-3094",
            "severity": "Critical",
            "status": "Active",
            "score": {"base": "10.000000", "version": "3.1"},
            "package": {"name": "xz-utils", "version": "5.6.0-0.2"},
        }
    },
    "location": "vulnerability-scanner",
}

BRUTE_FORCE_ALERT = {
    "timestamp": "2026-12-08T10:05:00.000+0000",
    "rule": {
        "level": 10,
        "description": "sshd: brute force trying to get access to the system.",
        "id": "5712",
        "groups": ["syslog", "sshd", "authentication_failures"],
    },
    "agent": {"id": "004", "name": "db-01", "ip": "10.0.1.70"},
    "id": "1733652300.1",
    "data": {"srcip": "203.0.113.9"},
    "location": "/var/log/auth.log",
}

POLICY = {
    "dry_run": False,
    "aws": {
        "region": "us-east-1",
        "sns_topic_arn": "arn:aws:sns:us-east-1:123456789012:security-alerts",
    },
    "archive": ["s3://security-archive/wazuh/"],
    "rules": [
        {"name": "record", "min_cvss": 7.0, "actions": ["archive"]},
        {"name": "alert", "min_cvss": 9.0, "actions": ["notify"]},
        {"name": "contain", "min_cvss": 10.0, "actions": ["isolate"]},
        {"name": "severe-events", "min_level": 12, "actions": ["notify"]},
    ],
}


def alert_with(base=VULNERABILITY_ALERT, **vulnerability):
    """Copy an alert, overriding fields of data.vulnerability."""
    data = copy.deepcopy(base)
    data["data"]["vulnerability"].update(vulnerability)
    return data


def policy_with(**changes):
    data = copy.deepcopy(POLICY)
    data.update(changes)
    return data


class TestWazuhAlert(unittest.TestCase):
    """Parsing of Wazuh alert JSON."""

    def test_vulnerability_alert(self):
        alert = WazuhAlert.from_dict(VULNERABILITY_ALERT)
        self.assertTrue(alert.is_vulnerability)
        self.assertEqual(alert.cve, "CVE-2024-3094")
        self.assertEqual(alert.cvss, 10.0)
        self.assertEqual(alert.severity, "Critical")
        self.assertEqual(alert.package, "xz-utils 5.6.0-0.2")
        self.assertEqual(alert.rule_level, 13)
        self.assertEqual(alert.rule_groups, ("vulnerability-detector",))
        self.assertEqual((alert.agent_id, alert.agent_name, alert.agent_ip),
                         ("003", "web-01", "10.0.1.64"))

    def test_older_cvss_layouts(self):
        legacy = alert_with()
        del legacy["data"]["vulnerability"]["score"]
        legacy["data"]["vulnerability"]["cvss"] = {
            "cvss2": {"base_score": "7.200000"},
            "cvss3": {"base_score": "7.800000"},
        }
        self.assertEqual(WazuhAlert.from_dict(legacy).cvss, 7.8)
        del legacy["data"]["vulnerability"]["cvss"]["cvss3"]
        self.assertEqual(WazuhAlert.from_dict(legacy).cvss, 7.2)

    def test_missing_or_bad_score(self):
        for value in ("", None, "n/a", "11.5", "-1"):
            alert = WazuhAlert.from_dict(alert_with(score={"base": value}))
            self.assertIsNone(alert.cvss, value)

    def test_event_alert(self):
        alert = WazuhAlert.from_dict(BRUTE_FORCE_ALERT)
        self.assertFalse(alert.is_vulnerability)
        self.assertIsNone(alert.cvss)
        self.assertEqual(alert.rule_level, 10)
        self.assertNotIn("vulnerability", alert.summary())

    def test_resolved_vulnerability_has_no_effective_score(self):
        alert = WazuhAlert.from_dict(alert_with(status="Solved"))
        self.assertEqual(alert.cvss, 10.0)
        self.assertTrue(alert.is_resolved)
        self.assertIsNone(alert.effective_cvss)

    def test_labels_nested_and_flat(self):
        nested = WazuhAlert.from_dict(VULNERABILITY_ALERT)
        self.assertEqual(nested.label("aws.instance-id"), INSTANCE_ID_LABEL)
        flat = copy.deepcopy(VULNERABILITY_ALERT)
        flat["agent"]["labels"] = {"aws.instance-id": "i-0aaaaaaaaaaaaaaaa"}
        self.assertEqual(WazuhAlert.from_dict(flat).label("aws.instance-id"),
                         "i-0aaaaaaaaaaaaaaaa")
        self.assertIsNone(nested.label("missing.label"))

    def test_indexer_document(self):
        alert = WazuhAlert.from_dict({"_index": "wazuh-alerts-4.x", "_source": VULNERABILITY_ALERT})
        self.assertEqual(alert.cve, "CVE-2024-3094")

    def test_rejects_other_json(self):
        for data in ({}, [], {"rule": "x"}, {"rule": {"level": "high"}}):
            with self.assertRaises(ValueError):
                WazuhAlert.from_dict(data)

    def test_summary(self):
        summary = WazuhAlert.from_dict(VULNERABILITY_ALERT).summary()
        self.assertEqual(summary["id"], "1733652000.7029312")
        self.assertEqual(summary["rule"], {
            "id": "23506", "level": 13, "groups": ["vulnerability-detector"],
            "description": "CVE-2024-3094 affects xz-utils",
        })
        self.assertEqual(summary["agent"], {"id": "003", "name": "web-01", "ip": "10.0.1.64"})
        self.assertEqual(summary["vulnerability"], {
            "cve": "CVE-2024-3094", "cvss": 10.0, "severity": "Critical",
            "status": "Active", "package": "xz-utils 5.6.0-0.2",
        })
        json.dumps(summary)  # has to be serialisable for SNS

    def test_minimal_alert(self):
        alert = WazuhAlert.from_dict({"rule": {"level": 3}})
        self.assertEqual((alert.alert_id, alert.agent_name, alert.rule_groups), ("", "", ()))
        self.assertEqual(alert.agent_labels, {})
        self.assertFalse(alert.is_resolved)

    def test_from_file(self):
        workdir = tempfile.mkdtemp(prefix="sentinelhub-test-")
        self.addCleanup(shutil.rmtree, workdir, ignore_errors=True)
        good = os.path.join(workdir, "alert.json")
        with open(good, "w", encoding="utf-8") as handle:
            json.dump(VULNERABILITY_ALERT, handle)
        self.assertEqual(WazuhAlert.from_file(good).cve, "CVE-2024-3094")

        bad = os.path.join(workdir, "bad.json")
        with open(bad, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        with self.assertRaises(ValueError) as caught:
            WazuhAlert.from_file(bad)
        self.assertIn("bad.json", str(caught.exception))
        with self.assertRaises(OSError):
            WazuhAlert.from_file(os.path.join(workdir, "missing.json"))


class TestPolicy(unittest.TestCase):
    """Validation and evaluation of the policy file."""

    def evaluate(self, alert, **changes):
        return Policy.from_dict(policy_with(**changes)).evaluate(WazuhAlert.from_dict(alert))

    def test_dry_run_is_the_default(self):
        data = policy_with()
        del data["dry_run"]
        self.assertTrue(Policy.from_dict(data).dry_run)
        self.assertFalse(Policy.from_dict(POLICY).dry_run)

    def test_thresholds_add_up(self):
        cases = [
            ("6.9", (), ()),
            ("7.0", ("record",), ("archive",)),
            ("9.8", ("record", "alert"), ("archive", "notify")),
            ("10.0", ("record", "alert", "contain"), ("isolate", "archive", "notify")),
        ]
        for score, rules, actions in cases:
            alert = alert_with(score={"base": score})
            alert["rule"]["level"] = 7
            decision = self.evaluate(alert)
            self.assertEqual(decision.matched_rules, rules, score)
            self.assertEqual(decision.actions, actions, score)

    def test_remediation_runs_before_notification(self):
        decision = self.evaluate(VULNERABILITY_ALERT, rules=[
            {"name": "all", "min_cvss": 9, "actions": ["notify", "stop", "archive", "isolate"]},
        ])
        self.assertEqual(decision.actions, ("isolate", "stop", "archive", "notify"))
        self.assertEqual(decision.remediation, ("isolate", "stop"))

    def test_level_rules_apply_to_any_alert(self):
        self.assertEqual(self.evaluate(BRUTE_FORCE_ALERT).actions, ())
        severe = copy.deepcopy(BRUTE_FORCE_ALERT)
        severe["rule"]["level"] = 12
        self.assertEqual(self.evaluate(severe).matched_rules, ("severe-events",))

    def test_cvss_rules_ignore_alerts_without_score(self):
        decision = self.evaluate(BRUTE_FORCE_ALERT, rules=[
            {"name": "any-cve", "min_cvss": 0, "actions": ["archive"]},
        ])
        self.assertEqual(decision.actions, ())

    def test_resolved_vulnerability_does_not_trigger_cvss_rules(self):
        alert = alert_with(status="Solved")
        alert["rule"]["level"] = 3
        self.assertEqual(self.evaluate(alert).actions, ())

    def test_conditions_are_combined(self):
        rules = [{"name": "ssh", "min_level": 10, "groups": ["sshd", "pam"],
                  "actions": ["notify"]}]
        self.assertEqual(self.evaluate(BRUTE_FORCE_ALERT, rules=rules).actions, ("notify",))
        self.assertEqual(self.evaluate(VULNERABILITY_ALERT, rules=rules).actions, ())
        rules[0]["min_level"] = 11
        self.assertEqual(self.evaluate(BRUTE_FORCE_ALERT, rules=rules).actions, ())

    def test_invalid_policies(self):
        def rule(**fields):
            data = {"name": "r", "min_cvss": 9, "actions": ["archive"]}
            data.update(fields)
            return {key: value for key, value in data.items() if value is not None}

        bad = [
            [],
            {"rules": []},
            policy_with(rules="isolate everything"),
            policy_with(dry_run="no"),
            policy_with(threshold=9),
            policy_with(aws={"sns_topic": "typo"}),
            policy_with(archive=["./local-directory"]),
            policy_with(archive=["gs://bucket/prefix"]),
            policy_with(archive=[], rules=[rule()]),
            policy_with(aws={}, rules=[rule(actions=["notify"])]),
            policy_with(rules=[rule(), rule()]),
            policy_with(rules=[rule(actions=[])]),
            policy_with(rules=[rule(actions=["terminate"])]),
            policy_with(rules=[rule(min_cvss=None)]),
            policy_with(rules=[rule(min_cvs=9)]),
            policy_with(rules=[rule(min_cvss=10.5)]),
            policy_with(rules=[rule(min_cvss="9")]),
            policy_with(rules=[rule(min_cvss=True)]),
            policy_with(rules=[rule(min_level=16)]),
            policy_with(rules=[rule(min_level=9.5)]),
            policy_with(rules=[rule(groups="sshd")]),
            policy_with(rules=["isolate"]),
            policy_with(rules=[rule(actions="isolate")]),
            policy_with(aws="us-east-1"),
            policy_with(archive={"s3": "bucket"}),
            policy_with(archive=[42]),
            policy_with(archive=["s3://"]),
        ]
        for data in bad:
            with self.assertRaises(PolicyError, msg=repr(data)):
                Policy.from_dict(data)

    def test_example_policy_is_valid_and_safe(self):
        policy = Policy.from_file(os.path.join(HERE, "wazuh-policy.example.json"))
        self.assertTrue(policy.dry_run)
        decision = policy.evaluate(WazuhAlert.from_dict(VULNERABILITY_ALERT))
        self.assertEqual(decision.actions, ("isolate", "archive", "notify"))

    def test_unreadable_policy_file(self):
        with self.assertRaises(PolicyError):
            Policy.from_file(os.path.join(HERE, "does-not-exist.json"))
        with self.assertRaises(PolicyError) as caught:
            Policy.from_file(os.path.join(HERE, "README.md"))
        self.assertIn("not valid JSON", str(caught.exception))

    def test_archive_accepts_a_single_location(self):
        policy = Policy.from_dict(policy_with(archive="az://alerts/wazuh/"))
        self.assertEqual(policy.archive, ("az://alerts/wazuh/",))

    def test_rules_get_default_names(self):
        policy = Policy.from_dict(policy_with(rules=[
            {"min_cvss": 9, "actions": ["archive"]},
            {"min_level": 12, "actions": ["archive"]},
        ]))
        self.assertEqual([rule.name for rule in policy.rules], ["rule-0", "rule-1"])

    def test_boundaries_are_inclusive(self):
        policy = Policy.from_dict(policy_with(rules=[
            {"name": "lowest", "min_cvss": 0, "min_level": 0, "actions": ["archive"]},
            {"name": "highest", "min_cvss": 10, "min_level": 15, "actions": ["notify"]},
        ]))
        top = alert_with()
        top["rule"]["level"] = 15
        self.assertEqual(policy.evaluate(WazuhAlert.from_dict(top)).matched_rules,
                         ("lowest", "highest"))
        bottom = alert_with(score={"base": "0.0"})
        bottom["rule"]["level"] = 0
        self.assertEqual(policy.evaluate(WazuhAlert.from_dict(bottom)).matched_rules,
                         ("lowest",))

    def test_describe(self):
        lines = describe(Policy.from_dict(policy_with(dry_run=True, rules=[
            {"name": "ssh", "min_level": 10, "min_cvss": 7.5, "groups": ["sshd", "pam"],
             "actions": ["archive"]},
        ])))
        self.assertEqual(lines, [
            "remediation: dry run",
            "ssh: CVSS >= 7.5 and level >= 10 and group in (sshd, pam) -> archive",
        ])
        self.assertEqual(describe(Policy.from_dict(POLICY))[0], "remediation: enforced")


FAKE_ENVIRONMENT = {
    "AWS_ACCESS_KEY_ID": "testing",
    "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_SESSION_TOKEN": "testing",
    "AWS_DEFAULT_REGION": "us-east-1",
    "AWS_CONFIG_FILE": os.devnull,
    "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
}


@unittest.skipIf(boto3 is None, "boto3 and moto are required (requirements-dev.txt)")
class WazuhAwsTestCase(unittest.TestCase):
    """A mocked account with one instance, an SNS topic and an archive bucket."""

    def setUp(self):
        environment = mock.patch.dict(os.environ, FAKE_ENVIRONMENT)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("AWS_PROFILE", None)

        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)

        self.workdir = tempfile.mkdtemp(prefix="sentinelhub-test-")
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)

        self.ec2 = boto3.client("ec2")
        self.vpc_id = self.ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        subnet_id = self.ec2.create_subnet(
            VpcId=self.vpc_id, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
        self.groups = sorted(
            self.ec2.create_security_group(
                GroupName=name, Description=name, VpcId=self.vpc_id)["GroupId"]
            for name in ("web", "ssh-admin")
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # moto warns about the made-up AMI
            self.instance_id = self.ec2.run_instances(
                ImageId="ami-12345678", MinCount=1, MaxCount=1, InstanceType="t3.micro",
                SubnetId=subnet_id, SecurityGroupIds=self.groups,
                PrivateIpAddress="10.0.1.64",
            )["Instances"][0]["InstanceId"]

        # A queue subscribed to the topic lets the tests read what was sent.
        self.sns = boto3.client("sns")
        self.topic_arn = self.sns.create_topic(Name="security-alerts")["TopicArn"]
        self.sqs = boto3.client("sqs")
        self.queue_url = self.sqs.create_queue(QueueName="alerts")["QueueUrl"]
        queue_arn = self.sqs.get_queue_attributes(
            QueueUrl=self.queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        self.sns.subscribe(TopicArn=self.topic_arn, Protocol="sqs", Endpoint=queue_arn)

        self.s3 = boto3.client("s3")
        self.s3.create_bucket(Bucket="security-archive")

    def alert(self, base=VULNERABILITY_ALERT, **vulnerability):
        """An alert whose agent label points at the test instance."""
        data = copy.deepcopy(base)
        data.setdefault("agent", {})["labels"] = {"aws": {"instance-id": self.instance_id}}
        if vulnerability:
            data["data"]["vulnerability"].update(vulnerability)
        return WazuhAlert.from_dict(data)

    def policy(self, **changes):
        data = policy_with(**changes)
        data["aws"] = dict(data["aws"], sns_topic_arn=self.topic_arn,
                           **changes.get("aws_extra", {}))
        data.pop("aws_extra", None)
        return Policy.from_dict(data)

    def responder(self, **changes):
        return WazuhResponder(self.policy(**changes))

    def notifications(self):
        messages = self.sqs.receive_message(
            QueueUrl=self.queue_url, MaxNumberOfMessages=10).get("Messages", [])
        envelopes = [json.loads(message["Body"]) for message in messages]
        return [(e["Subject"], json.loads(e["Message"])) for e in envelopes]

    def instance(self):
        return self.ec2.describe_instances(
            InstanceIds=[self.instance_id])["Reservations"][0]["Instances"][0]

    def instance_groups(self):
        """Security groups on the instance's network interfaces."""
        interfaces = self.ec2.describe_network_interfaces(Filters=[
            {"Name": "attachment.instance-id", "Values": [self.instance_id]},
        ])["NetworkInterfaces"]
        return sorted(group["GroupId"] for eni in interfaces for group in eni["Groups"])

    def instance_tags(self):
        return {tag["Key"]: tag["Value"] for tag in self.instance().get("Tags", [])}

    def quarantine_group(self):
        groups = self.ec2.describe_security_groups(Filters=[
            {"Name": "group-name", "Values": ["sentinelhub-quarantine"]},
        ])["SecurityGroups"]
        return groups[0] if groups else None

    def assertIsolated(self):
        # moto keeps reporting the launch-time groups on an interface after
        # they are replaced, so only membership can be checked here. The
        # exact group list is asserted on the API call in TestContainment.
        self.assertIn("sentinelhub:quarantined", self.instance_tags())
        self.assertIn(self.quarantine_group()["GroupId"], self.instance_groups())

    def assertNotIsolated(self):
        self.assertNotIn("sentinelhub:quarantined", self.instance_tags())
        self.assertEqual(self.instance_groups(), self.groups)

    def archived(self):
        listing = self.s3.list_objects_v2(Bucket="security-archive")
        return [item["Key"] for item in listing.get("Contents", [])]


class TestInstanceLookup(WazuhAwsTestCase):
    """Mapping a Wazuh agent to an EC2 instance."""

    def lookup(self, data, **options):
        responder = self.responder(aws_extra=options)
        return responder.aws.resolve_instance(WazuhAlert.from_dict(data))

    def test_agent_label(self):
        self.assertEqual(self.lookup(VULNERABILITY_ALERT), INSTANCE_ID_LABEL)

    def test_custom_label_name(self):
        data = copy.deepcopy(VULNERABILITY_ALERT)
        data["agent"]["labels"] = {"instance": "i-0bbbbbbbbbbbbbbbb"}
        self.assertEqual(self.lookup(data, instance_id_label="instance"), "i-0bbbbbbbbbbbbbbbb")

    def test_agent_named_after_instance(self):
        data = copy.deepcopy(BRUTE_FORCE_ALERT)
        data["agent"]["name"] = "i-0ccccccccccccccc1"
        self.assertEqual(self.lookup(data), "i-0ccccccccccccccc1")

    def test_label_that_is_not_an_instance_id_is_ignored(self):
        data = copy.deepcopy(VULNERABILITY_ALERT)
        data["agent"]["labels"] = {"aws": {"instance-id": "web server; rm -rf /"}}
        self.assertIsNone(self.lookup(data))

    def test_private_ip_only_when_enabled(self):
        data = copy.deepcopy(VULNERABILITY_ALERT)
        del data["agent"]["labels"]
        self.assertIsNone(self.lookup(data))
        self.assertEqual(self.lookup(data, resolve_by_private_ip=True), self.instance_id)

    def test_private_ip_without_single_match(self):
        data = copy.deepcopy(BRUTE_FORCE_ALERT)  # 10.0.1.70 belongs to nobody
        self.assertIsNone(self.lookup(data, resolve_by_private_ip=True))


class TestContainment(WazuhAwsTestCase):
    """Isolating, restoring and stopping instances."""

    def setUp(self):
        super().setUp()
        self.aws = self.responder().aws
        # Record the group changes that are sent to EC2.
        self.group_changes = []
        real_modify = self.aws.ec2.modify_network_interface_attribute

        def modify(**kwargs):
            self.group_changes.append(sorted(kwargs["Groups"]))
            return real_modify(**kwargs)

        patcher = mock.patch.object(
            self.aws.ec2, "modify_network_interface_attribute", side_effect=modify)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_isolate_then_restore(self):
        from wazuh_response.aws import TAG_ORIGINAL_GROUPS, TAG_QUARANTINED, Skipped

        self.assertIn("isolated", self.aws.isolate(self.instance_id, "CVE-2024-3094"))

        quarantine = self.quarantine_group()
        self.assertEqual(quarantine["VpcId"], self.vpc_id)
        self.assertEqual(quarantine["IpPermissions"], [])
        self.assertEqual(quarantine["IpPermissionsEgress"], [])
        # The quarantine group replaces every other group on the interface.
        self.assertEqual(self.group_changes, [[quarantine["GroupId"]]])
        self.assertIsolated()
        self.assertIn("CVE-2024-3094", self.instance_tags()[TAG_QUARANTINED])

        interface = self.ec2.describe_network_interfaces(Filters=[
            {"Name": "attachment.instance-id", "Values": [self.instance_id]},
        ])["NetworkInterfaces"][0]
        recorded = {tag["Key"]: tag["Value"] for tag in interface["TagSet"]}
        self.assertEqual(sorted(recorded[TAG_ORIGINAL_GROUPS].split(",")), self.groups)

        # A second alert must not overwrite the recorded groups.
        with self.assertRaises(Skipped):
            self.aws.isolate(self.instance_id, "CVE-2024-0001")
        self.assertEqual(len(self.group_changes), 1)

        self.assertIn("restored", self.aws.restore(self.instance_id))
        self.assertEqual(self.group_changes[1], self.groups)
        self.assertNotIsolated()
        with self.assertRaises(Skipped):
            self.aws.restore(self.instance_id)

    def test_interrupted_isolation_can_be_retried_and_restored(self):
        from botocore.exceptions import ClientError
        denied = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}},
            "ModifyNetworkInterfaceAttribute")
        with mock.patch.object(self.aws.ec2, "modify_network_interface_attribute",
                               side_effect=denied):
            with self.assertRaises(ProviderError):
                self.aws.isolate(self.instance_id, "first try")
        self.assertNotIn("sentinelhub:quarantined", self.instance_tags())

        self.assertIn("isolated", self.aws.isolate(self.instance_id, "second try"))
        self.assertIsolated()
        self.aws.restore(self.instance_id)
        self.assertEqual(self.group_changes[-1], self.groups)
        self.assertNotIsolated()

    def test_quarantine_group_is_reused(self):
        self.aws.isolate(self.instance_id, "first")
        first = self.quarantine_group()["GroupId"]
        self.aws.restore(self.instance_id)
        self.aws.isolate(self.instance_id, "second")
        self.assertEqual(self.group_changes, [[first], self.groups, [first]])

    def test_refuses_quarantine_group_with_rules(self):
        group_id = self.ec2.create_security_group(
            GroupName="sentinelhub-quarantine", Description="x", VpcId=self.vpc_id)["GroupId"]
        with self.assertRaises(ProviderError) as caught:
            self.aws.isolate(self.instance_id, "test")  # default egress rule still there
        self.assertIn(group_id, str(caught.exception))
        self.assertNotIsolated()

    def test_quarantine_group_by_id_must_be_in_the_same_vpc(self):
        other_vpc = self.ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
        group_id = self.ec2.create_security_group(
            GroupName="elsewhere", Description="x", VpcId=other_vpc)["GroupId"]
        aws = self.responder(aws_extra={"quarantine_security_group": group_id}).aws
        with self.assertRaises(ProviderError):
            aws.isolate(self.instance_id, "test")
        self.assertNotIsolated()

    def test_protected_instances_are_left_alone(self):
        from wazuh_response.aws import Skipped
        self.ec2.create_tags(Resources=[self.instance_id],
                             Tags=[{"Key": "sentinelhub:protected", "Value": "true"}])
        with self.assertRaises(Skipped):
            self.aws.isolate(self.instance_id, "test")
        with self.assertRaises(Skipped):
            self.aws.stop(self.instance_id)
        self.assertEqual(self.group_changes, [])
        self.assertEqual(self.instance()["State"]["Name"], "running")

    def test_stop(self):
        from wazuh_response.aws import Skipped
        self.assertEqual(self.aws.stop(self.instance_id), "stop requested")
        self.assertIn(self.instance()["State"]["Name"], ("stopping", "stopped"))
        with self.assertRaises(Skipped):
            self.aws.stop(self.instance_id)

    def test_unknown_instance(self):
        for call in (lambda: self.aws.isolate("i-0ddddddddddddddd1", "test"),
                     lambda: self.aws.stop("i-0ddddddddddddddd1"),
                     lambda: self.aws.restore("i-0ddddddddddddddd1"),
                     lambda: self.aws.preview("stop", "i-0ddddddddddddddd1")):
            with self.assertRaises(ProviderError):
                call()

    def test_terminated_instance_is_skipped(self):
        from wazuh_response.aws import Skipped
        self.ec2.terminate_instances(InstanceIds=[self.instance_id])
        for call in (lambda: self.aws.isolate(self.instance_id, "test"),
                     lambda: self.aws.stop(self.instance_id)):
            with self.assertRaises(Skipped):
                call()
        self.assertEqual(self.group_changes, [])

    def test_stopped_instance_can_still_be_isolated_and_restored(self):
        self.aws.stop(self.instance_id)
        self.aws.isolate(self.instance_id, "test")
        self.assertIsolated()
        self.aws.restore(self.instance_id)
        self.assertNotIsolated()

    def test_preview_reports_what_would_happen_without_doing_it(self):
        from wazuh_response.aws import Skipped
        self.assertEqual(self.aws.preview("isolate", self.instance_id),
                         "would isolate %s" % self.instance_id)
        self.assertEqual(self.aws.preview("stop", self.instance_id),
                         "would stop %s" % self.instance_id)
        self.assertEqual(self.group_changes, [])
        self.assertEqual(self.instance()["State"]["Name"], "running")
        self.assertIsNone(self.quarantine_group())

        self.aws.isolate(self.instance_id, "test")
        self.aws.stop(self.instance_id)
        for action in ("isolate", "stop"):
            with self.assertRaises(Skipped):
                self.aws.preview(action, self.instance_id)

    def test_quarantine_group_by_id(self):
        group_id = self.ec2.create_security_group(
            GroupName="lockdown", Description="x", VpcId=self.vpc_id)["GroupId"]
        egress = self.ec2.describe_security_groups(
            GroupIds=[group_id])["SecurityGroups"][0]["IpPermissionsEgress"]
        self.ec2.revoke_security_group_egress(GroupId=group_id, IpPermissions=egress)

        aws = self.responder(aws_extra={"quarantine_security_group": group_id}).aws
        self.assertEqual(aws.isolate(self.instance_id, "test"), "isolated with %s" % group_id)
        self.assertIsNone(self.quarantine_group())  # nothing was created by name

    def test_quarantine_group_id_that_does_not_exist(self):
        aws = self.responder(
            aws_extra={"quarantine_security_group": "sg-0123456789abcdef0"}).aws
        with self.assertRaises(ProviderError):
            aws.isolate(self.instance_id, "test")
        self.assertNotIsolated()

    def test_instance_without_interfaces_or_with_too_many_groups(self):
        with mock.patch.object(self.aws, "_interfaces", return_value=[]):
            with self.assertRaises(ProviderError):
                self.aws.isolate(self.instance_id, "test")

        crowded = [{
            "NetworkInterfaceId": "eni-0123456789abcdef0",
            "Groups": [{"GroupId": "sg-%017d" % number} for number in range(16)],
        }]
        with mock.patch.object(self.aws, "_interfaces", return_value=crowded):
            with self.assertRaises(ProviderError) as caught:
                self.aws.isolate(self.instance_id, "test")
        self.assertIn("too many security groups", str(caught.exception))
        self.assertEqual(self.group_changes, [])
        self.assertNotIn("sentinelhub:quarantined", self.instance_tags())

    def test_lookups_that_come_back_empty(self):
        with mock.patch.object(self.aws.ec2, "describe_instances",
                               return_value={"Reservations": []}):
            with self.assertRaises(ObjectNotFoundError):
                self.aws.stop(self.instance_id)

        aws = self.responder(
            aws_extra={"quarantine_security_group": "sg-0123456789abcdef0"}).aws
        with mock.patch.object(aws.ec2, "describe_security_groups",
                               return_value={"SecurityGroups": []}):
            with self.assertRaises(ObjectNotFoundError):
                aws.isolate(self.instance_id, "test")

    def test_new_quarantine_group_without_default_egress_rule(self):
        created = {"GroupId": "sg-0aaaaaaaaaaaaaaaa", "VpcId": self.vpc_id,
                   "IpPermissions": [], "IpPermissionsEgress": []}
        answers = [{"SecurityGroups": []}, {"SecurityGroups": [created]}]
        with mock.patch.object(self.aws.ec2, "describe_security_groups", side_effect=answers), \
                mock.patch.object(self.aws.ec2, "create_security_group",
                                  return_value={"GroupId": created["GroupId"]}) as create, \
                mock.patch.object(self.aws.ec2, "revoke_security_group_egress") as revoke:
            self.assertEqual(self.aws._quarantine_group(self.vpc_id), created["GroupId"])
        self.assertEqual(create.call_args.kwargs["VpcId"], self.vpc_id)
        revoke.assert_not_called()

    def test_long_reason_fits_in_a_tag(self):
        self.aws.isolate(self.instance_id, "x" * 400)
        self.assertEqual(len(self.instance_tags()["sentinelhub:quarantined"]), 256)


class TestNotifications(WazuhAwsTestCase):
    """Publishing to SNS."""

    def test_subject_is_cleaned_up(self):
        aws = self.responder().aws
        aws.notify("Caf\u00e9 alert\nwith a line break and " + "x" * 200, {"n": 1})
        ((subject, message),) = self.notifications()
        self.assertEqual(message, {"n": 1})
        self.assertTrue(subject.startswith("Caf? alert with a line break and xxx"))
        self.assertEqual(len(subject), 99)

    def test_without_topic(self):
        aws = self.responder().aws
        aws.sns_topic_arn = None
        with self.assertRaises(ProviderError):
            aws.notify("subject", {})

    def test_client_uses_the_region_of_the_topic(self):
        aws = self.responder().aws
        aws.sns_topic_arn = "arn:aws:sns:eu-west-1:123456789012:elsewhere"
        boto3.client("sns", region_name="eu-west-1").create_topic(Name="elsewhere")
        aws.notify("subject", {"ok": True})  # would fail with NotFound in us-east-1

    def test_missing_boto3(self):
        from wazuh_response.aws import AwsResponder
        with mock.patch("wazuh_response.aws.boto3", None):
            with self.assertRaises(MissingDependencyError):
                AwsResponder()


class TestProcessing(WazuhAwsTestCase):
    """End to end: alert in, actions out."""

    def test_below_threshold_does_nothing(self):
        report = self.responder().process(self.alert(BRUTE_FORCE_ALERT))
        self.assertEqual(report["actions"], {})
        self.assertTrue(report["ok"])
        self.assertEqual(self.notifications(), [])
        self.assertEqual(self.archived(), [])

    def test_critical_cve_is_contained_archived_and_reported(self):
        report = self.responder().process(self.alert())
        self.assertTrue(report["ok"])
        self.assertEqual(report["instance_id"], self.instance_id)
        self.assertEqual(list(report["actions"]), ["isolate", "archive", "notify"])
        self.assertEqual({r["status"] for r in report["actions"].values()}, {"done"})
        self.assertIsolated()

        (key,) = self.archived()
        self.assertRegex(key, r"^wazuh/\d{4}/\d{2}/\d{2}/web-01-1733652000\.7029312\.json$")
        stored = json.loads(self.s3.get_object(Bucket="security-archive", Key=key)["Body"].read())
        self.assertEqual(stored["data"]["vulnerability"]["cve"], "CVE-2024-3094")

        ((subject, message),) = self.notifications()
        self.assertEqual(subject, "[SentinelHub] CVE-2024-3094 (CVSS 10.0) on web-01")
        self.assertEqual(message["alert"]["vulnerability"]["cve"], "CVE-2024-3094")
        self.assertEqual(message["actions"]["isolate"]["status"], "done")
        self.assertEqual(message["instance_id"], self.instance_id)

    def test_dry_run_changes_nothing_but_still_reports(self):
        report = self.responder(dry_run=True).process(self.alert())
        self.assertTrue(report["ok"])
        self.assertEqual(report["actions"]["isolate"], {
            "status": "dry-run", "detail": "would isolate %s" % self.instance_id,
        })
        self.assertNotIsolated()
        self.assertIsNone(self.quarantine_group())
        ((subject, _),) = self.notifications()
        self.assertTrue(subject.startswith("[SentinelHub] [dry run] CVE-2024-3094"))

    def test_isolate_and_stop(self):
        rules = [{"name": "shut-down", "min_cvss": 10, "actions": ["stop", "isolate"]}]
        report = self.responder(rules=rules).process(self.alert())
        self.assertEqual(list(report["actions"]), ["isolate", "stop"])
        self.assertIn(self.instance()["State"]["Name"], ("stopping", "stopped"))
        self.assertIsolated()

    def test_repeat_alert_is_skipped_not_failed(self):
        responder = self.responder()
        responder.process(self.alert())
        report = responder.process(self.alert(cve="CVE-2024-0002"))
        self.assertEqual(report["actions"]["isolate"]["status"], "skipped")
        self.assertTrue(report["ok"])

    def test_unknown_instance_fails_remediation_but_still_notifies(self):
        data = copy.deepcopy(VULNERABILITY_ALERT)
        del data["agent"]["labels"]
        report = self.responder().process(WazuhAlert.from_dict(data))
        self.assertFalse(report["ok"])
        self.assertEqual(report["actions"]["isolate"]["status"], "failed")
        self.assertIn("web-01", report["actions"]["isolate"]["detail"])
        self.assertEqual(report["actions"]["notify"]["status"], "done")
        ((_, message),) = self.notifications()
        self.assertEqual(message["actions"]["isolate"]["status"], "failed")
        self.assertNotIsolated()

    def test_notification_failure_does_not_stop_containment(self):
        responder = self.responder()
        responder.aws.sns_topic_arn = "arn:aws:sns:us-east-1:123456789012:missing"
        report = responder.process(self.alert())
        self.assertFalse(report["ok"])
        self.assertEqual(report["actions"]["isolate"]["status"], "done")
        self.assertEqual(report["actions"]["notify"]["status"], "failed")

    def test_dry_run_reports_skips_and_lookup_failures(self):
        self.ec2.create_tags(Resources=[self.instance_id],
                             Tags=[{"Key": "sentinelhub:protected", "Value": "yes"}])
        report = self.responder(dry_run=True).process(self.alert())
        self.assertEqual(report["actions"]["isolate"]["status"], "skipped")
        self.assertIn("sentinelhub:protected", report["actions"]["isolate"]["detail"])
        self.assertTrue(report["ok"])

        data = copy.deepcopy(VULNERABILITY_ALERT)  # label points at no instance
        report = self.responder(dry_run=True).process(WazuhAlert.from_dict(data))
        self.assertEqual(report["actions"]["isolate"]["status"], "failed")
        self.assertFalse(report["ok"])
        self.assertNotIsolated()

    def test_protected_instance_is_reported_not_touched(self):
        self.ec2.create_tags(Resources=[self.instance_id],
                             Tags=[{"Key": "sentinelhub:protected", "Value": "yes"}])
        rules = [{"name": "all", "min_cvss": 10, "actions": ["isolate", "stop", "notify"]}]
        report = self.responder(rules=rules).process(self.alert())
        self.assertEqual(report["actions"]["isolate"]["status"], "skipped")
        self.assertEqual(report["actions"]["stop"]["status"], "skipped")
        self.assertEqual(report["actions"]["notify"]["status"], "done")
        self.assertTrue(report["ok"])
        self.assertEqual(self.instance()["State"]["Name"], "running")
        self.assertNotIn("sentinelhub:quarantined", self.instance_tags())

    def test_custom_protected_tag(self):
        self.ec2.create_tags(Resources=[self.instance_id],
                             Tags=[{"Key": "do-not-touch", "Value": ""}])
        report = self.responder(aws_extra={"protected_tag": "do-not-touch"}).process(self.alert())
        self.assertEqual(report["actions"]["isolate"]["status"], "skipped")

    def test_lookup_error_is_reported(self):
        responder = self.responder()
        with mock.patch.object(responder.aws, "resolve_instance",
                               side_effect=ProviderError("EC2 is unreachable")):
            report = responder.process(self.alert())
        self.assertEqual(report["actions"]["isolate"],
                         {"status": "failed", "detail": "EC2 is unreachable"})
        self.assertEqual(report["actions"]["notify"]["status"], "done")

    def test_archive_failure_does_not_stop_the_rest(self):
        report = self.responder(archive=["s3://no-such-bucket/x/"]).process(self.alert())
        self.assertEqual(report["actions"]["archive"]["status"], "failed")
        self.assertEqual(report["actions"]["isolate"]["status"], "done")
        self.assertEqual(report["actions"]["notify"]["status"], "done")
        self.assertFalse(report["ok"])

    def test_archive_to_several_locations(self):
        self.s3.create_bucket(Bucket="second-archive")
        rules = [{"name": "keep", "min_cvss": 7, "actions": ["archive"]}]
        report = self.responder(
            rules=rules, archive=["s3://security-archive/a", "s3://second-archive/b/"],
        ).process(self.alert())
        self.assertEqual(report["actions"]["archive"]["status"], "done")
        self.assertEqual(len(self.archived()), 1)
        second = self.s3.list_objects_v2(Bucket="second-archive")["Contents"]
        self.assertTrue(second[0]["Key"].startswith("b/"))

    def test_archive_name_is_safe_for_odd_agent_names(self):
        data = self.alert().raw
        data["agent"]["name"] = "../../web 01"
        data["id"] = ""
        rules = [{"name": "keep", "min_cvss": 7, "actions": ["archive"]}]
        self.responder(rules=rules).process(WazuhAlert.from_dict(data))
        (key,) = self.archived()
        self.assertRegex(key, r"^wazuh/\d{4}/\d{2}/\d{2}/\.\._\.\._web_01-[0-9a-f]{32}\.json$")

    def test_restore_through_the_responder(self):
        responder = self.responder()
        self.assertEqual(responder.restore(self.instance_id)["status"], "skipped")
        responder.process(self.alert())
        self.assertEqual(responder.restore(self.instance_id)["status"], "done")
        self.assertNotIsolated()

    def test_resolved_vulnerability_is_left_alone(self):
        alert = self.alert(status="Solved")
        alert.raw["rule"]["level"] = 3
        report = self.responder().process(WazuhAlert.from_dict(alert.raw))
        self.assertEqual(report["actions"], {})
        self.assertNotIsolated()

    def test_subject_for_cve_without_score(self):
        rules = [{"name": "any", "min_level": 1, "actions": ["notify"]}]
        self.responder(rules=rules).process(self.alert(score={"base": ""}))
        ((subject, message),) = self.notifications()
        self.assertEqual(subject, "[SentinelHub] CVE-2024-3094 on web-01")
        self.assertIsNone(message["alert"]["vulnerability"]["cvss"])

    def test_event_alert_subject(self):
        severe = copy.deepcopy(BRUTE_FORCE_ALERT)
        severe["rule"]["level"] = 12
        self.responder().process(self.alert(severe))
        ((subject, _),) = self.notifications()
        self.assertTrue(subject.startswith("[SentinelHub] level 12: sshd: brute force"))
        self.assertLess(len(subject), 100)


class TestWazuhCommandLine(WazuhAwsTestCase):
    """The ``wazuh`` commands and the integration script."""

    def setUp(self):
        super().setUp()
        data = policy_with()
        data["aws"]["sns_topic_arn"] = self.topic_arn
        self.policy_path = self.write("policy.json", data)
        self.alert_path = self.write("alert.json", self.alert().raw)

    def write(self, name, data):
        path = os.path.join(self.workdir, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return path

    def run_cli(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(list(arguments))
        return code, output.getvalue()

    def test_command_is_listed_in_the_help(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("--help")
        self.assertEqual(caught.exception.code, 0)
        for arguments in (["wazuh"], ["wazuh", "isolate-everything"]):
            with self.assertRaises(SystemExit) as caught, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.run_cli(*arguments)
            self.assertEqual(caught.exception.code, 2)

    def test_evaluate_touches_nothing(self):
        code, output = self.run_cli("wazuh", "evaluate", self.alert_path,
                                    "--policy", self.policy_path)
        self.assertEqual(code, 0)
        self.assertIn("matched rules: record, alert, contain, severe-events", output)
        self.assertIn("actions:       isolate, archive, notify", output)
        self.assertNotIsolated()
        self.assertEqual(self.notifications(), [])

    def test_process_then_restore(self):
        code, output = self.run_cli("wazuh", "process", self.alert_path,
                                    "--policy", self.policy_path)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["actions"]["isolate"]["status"], "done")
        self.assertIsolated()

        code, output = self.run_cli("wazuh", "restore", self.instance_id,
                                    "--policy", self.policy_path)
        self.assertEqual(code, 0)
        self.assertIn("done: restored", output)
        self.assertNotIsolated()

    def test_failed_action_sets_exit_code(self):
        data = self.alert().raw
        del data["agent"]["labels"]
        code, _ = self.run_cli("wazuh", "process", self.write("unmapped.json", data),
                               "--policy", self.policy_path)
        self.assertEqual(code, 1)

    def test_bad_input_sets_exit_code(self):
        broken = self.write("broken.json", {"rules": []})
        self.assertEqual(self.run_cli("wazuh", "process", self.alert_path,
                                      "--policy", broken)[0], 1)
        self.assertEqual(self.run_cli("wazuh", "process", broken,
                                      "--policy", self.policy_path)[0], 1)
        with mock.patch.dict(os.environ):
            os.environ.pop("SENTINELHUB_WAZUH_POLICY", None)
            self.assertEqual(self.run_cli("wazuh", "process", self.alert_path)[0], 1)


if __name__ == "__main__":
    unittest.main()
