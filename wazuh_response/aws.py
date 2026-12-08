"""AWS side of the Wazuh response: SNS alerts and EC2 containment."""

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from providers import MissingDependencyError, ObjectNotFoundError, ProviderError
from providers.aws import aws_errors

from .alert import WazuhAlert

try:
    import boto3
    from botocore.config import Config
except ImportError:  # pragma: no cover - exercised only without boto3
    boto3 = None

logger = logging.getLogger(__name__)

TAG_QUARANTINED = "sentinelhub:quarantined"
TAG_ORIGINAL_GROUPS = "sentinelhub:original-security-groups"
DEFAULT_PROTECTED_TAG = "sentinelhub:protected"
DEFAULT_QUARANTINE_GROUP = "sentinelhub-quarantine"
DEFAULT_INSTANCE_LABEL = "aws.instance-id"

_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")
_TAG_VALUE_LIMIT = 256
_SNS_SUBJECT_LIMIT = 100


class Skipped(Exception):
    """A remediation was deliberately not carried out; the message says why."""


class AwsResponder:
    """Sends alerts to SNS and isolates, stops or restores EC2 instances.

    :param region: region of the EC2 instances.
    :param profile: named profile from ``~/.aws/config``.
    :param sns_topic_arn: topic for notifications.
    :param quarantine_security_group: security group id (``sg-...``) or a
        group name. A name is looked up in the instance's VPC and the group
        is created there if it does not exist.
    :param instance_id_label: Wazuh agent label holding the instance id.
    :param resolve_by_private_ip: fall back to looking the agent IP up in
        EC2. Off by default because private addresses repeat across VPCs.
    :param protected_tag: instances carrying this tag are never touched.
    """

    def __init__(
        self,
        region: Optional[str] = None,
        profile: Optional[str] = None,
        sns_topic_arn: Optional[str] = None,
        quarantine_security_group: str = DEFAULT_QUARANTINE_GROUP,
        instance_id_label: str = DEFAULT_INSTANCE_LABEL,
        resolve_by_private_ip: bool = False,
        protected_tag: str = DEFAULT_PROTECTED_TAG,
        session=None,
    ):
        if boto3 is None:
            raise MissingDependencyError(
                "boto3 is required for AWS support: pip install -r requirements.txt"
            )
        self.sns_topic_arn = sns_topic_arn
        self.quarantine_security_group = quarantine_security_group
        self.instance_id_label = instance_id_label
        self.resolve_by_private_ip = resolve_by_private_ip
        self.protected_tag = protected_tag
        self._config = Config(
            retries={"max_attempts": 5, "mode": "standard"},
            user_agent_extra="sentinelhub",
        )
        with aws_errors("creating AWS session"):
            self._session = session or boto3.session.Session(
                profile_name=profile, region_name=region
            )
        self._ec2_client = None

    @property
    def ec2(self):
        if self._ec2_client is None:
            with aws_errors("creating EC2 client"):
                self._ec2_client = self._session.client("ec2", config=self._config)
        return self._ec2_client

    # -- notifications -----------------------------------------------------

    def notify(self, subject: str, message: Dict[str, Any]) -> None:
        """Publish a JSON message to the SNS topic."""
        if not self.sns_topic_arn:
            raise ProviderError("no SNS topic configured (aws.sns_topic_arn)")
        # Subjects must be ASCII without line breaks and under 100 characters.
        subject = subject.encode("ascii", "replace").decode("ascii")
        subject = " ".join(subject.split())[:_SNS_SUBJECT_LIMIT - 1]
        # The client has to be in the topic's region, which is the fourth
        # field of the ARN: arn:aws:sns:REGION:ACCOUNT:NAME
        parts = self.sns_topic_arn.split(":")
        region = parts[3] if len(parts) == 6 and parts[3] else None
        with aws_errors("publishing to %s" % self.sns_topic_arn):
            sns = self._session.client("sns", region_name=region, config=self._config)
            sns.publish(
                TopicArn=self.sns_topic_arn,
                Subject=subject,
                Message=json.dumps(message, indent=2, sort_keys=True, default=str),
            )

    # -- finding the instance ----------------------------------------------

    def resolve_instance(self, alert: WazuhAlert) -> Optional[str]:
        """Work out which EC2 instance a Wazuh agent runs on.

        Tried in order: the agent label, an agent name that is an instance
        id, and (only when enabled) the agent's private IP address.
        """
        for candidate in (alert.label(self.instance_id_label), alert.agent_name):
            if candidate and _INSTANCE_ID.match(candidate):
                return candidate

        if not self.resolve_by_private_ip or not alert.agent_ip:
            return None
        with aws_errors("looking up instance with address %s" % alert.agent_ip):
            response = self.ec2.describe_instances(Filters=[
                {"Name": "private-ip-address", "Values": [alert.agent_ip]},
                {"Name": "instance-state-name",
                 "Values": ["pending", "running", "stopping", "stopped"]},
            ])
        found = [
            instance["InstanceId"]
            for reservation in response.get("Reservations", [])
            for instance in reservation.get("Instances", [])
        ]
        if len(found) != 1:
            # No match, or the same address in several VPCs: do not guess.
            logger.warning("address %s matches %d instances, not using it",
                           alert.agent_ip, len(found))
            return None
        return found[0]

    def _instance(self, instance_id: str) -> Dict[str, Any]:
        with aws_errors("describing %s" % instance_id):
            response = self.ec2.describe_instances(InstanceIds=[instance_id])
        for reservation in response.get("Reservations", []):
            for instance in reservation.get("Instances", []):
                return instance
        raise ObjectNotFoundError("instance %s not found" % instance_id)

    def _interfaces(self, instance_id: str) -> List[Dict[str, Any]]:
        with aws_errors("listing network interfaces of %s" % instance_id):
            response = self.ec2.describe_network_interfaces(Filters=[
                {"Name": "attachment.instance-id", "Values": [instance_id]},
            ])
        return response.get("NetworkInterfaces", [])

    @staticmethod
    def _tags(resource: Dict[str, Any], key: str = "Tags") -> Dict[str, str]:
        return {tag["Key"]: tag["Value"] for tag in resource.get(key) or []}

    def _guard(self, action: str, instance: Dict[str, Any]) -> None:
        """Raise :class:`Skipped` if ``action`` should not touch the instance."""
        state = instance["State"]["Name"]
        tags = self._tags(instance)
        if state in ("shutting-down", "terminated"):
            raise Skipped("instance is %s" % state)
        if self.protected_tag in tags:
            raise Skipped("instance has the %s tag" % self.protected_tag)
        if action == "isolate" and TAG_QUARANTINED in tags:
            raise Skipped("instance is already isolated")
        if action == "stop" and state not in ("pending", "running"):
            raise Skipped("instance is %s" % state)

    def preview(self, action: str, instance_id: str) -> str:
        """Check that ``action`` could be carried out, without changing anything.

        Used for dry runs, so that they report the same skips (protected,
        already isolated, not running) and the same lookup failures as the
        real thing.
        """
        self._guard(action, self._instance(instance_id))
        return "would %s %s" % (action, instance_id)

    # -- containment -------------------------------------------------------

    def _quarantine_group(self, vpc_id: str) -> str:
        """Return the id of the quarantine group, creating it by name if needed.

        The group must have no rules at all: an instance whose interfaces
        only belong to it can neither receive nor open connections.
        """
        wanted = self.quarantine_security_group
        if wanted.startswith("sg-"):
            query = {"GroupIds": [wanted]}
        else:
            query = {"Filters": [
                {"Name": "group-name", "Values": [wanted]},
                {"Name": "vpc-id", "Values": [vpc_id]},
            ]}
        with aws_errors("looking up security group %s" % wanted):
            groups = self.ec2.describe_security_groups(**query)["SecurityGroups"]

        if groups:
            group = groups[0]
            if group.get("VpcId") != vpc_id:
                raise ProviderError(
                    "security group %s is in %s but the instance is in %s"
                    % (wanted, group.get("VpcId"), vpc_id)
                )
            if group.get("IpPermissions") or group.get("IpPermissionsEgress"):
                raise ProviderError(
                    "security group %s has rules, refusing to use it for "
                    "isolation" % group["GroupId"]
                )
            return group["GroupId"]

        if wanted.startswith("sg-"):
            raise ObjectNotFoundError("security group %s not found" % wanted)

        with aws_errors("creating security group %s in %s" % (wanted, vpc_id)):
            group_id = self.ec2.create_security_group(
                GroupName=wanted,
                Description="SentinelHub quarantine: no traffic in or out",
                VpcId=vpc_id,
            )["GroupId"]
            # New groups come with an allow-all egress rule.
            created = self.ec2.describe_security_groups(GroupIds=[group_id])
            egress = created["SecurityGroups"][0].get("IpPermissionsEgress")
            if egress:
                self.ec2.revoke_security_group_egress(
                    GroupId=group_id, IpPermissions=egress
                )
        logger.info("created quarantine security group %s in %s", group_id, vpc_id)
        return group_id

    def isolate(self, instance_id: str, reason: str) -> str:
        """Cut an instance off from the network by swapping its security groups.

        The previous groups are written to a tag on each network interface
        first, so :meth:`restore` can put them back.
        """
        instance = self._instance(instance_id)
        self._guard("isolate", instance)

        group_id = self._quarantine_group(instance["VpcId"])
        interfaces = self._interfaces(instance_id)
        if not interfaces:
            raise ProviderError("%s has no network interfaces" % instance_id)

        to_record = {}
        for interface in interfaces:
            # An interface that still carries the tag was switched by an
            # earlier attempt that did not finish; its recorded groups are
            # the real ones and must not be overwritten.
            if TAG_ORIGINAL_GROUPS in self._tags(interface, "TagSet"):
                continue
            value = ",".join(group["GroupId"] for group in interface["Groups"])
            if len(value) > _TAG_VALUE_LIMIT:
                raise ProviderError(
                    "%s has too many security groups to record in a tag"
                    % interface["NetworkInterfaceId"]
                )
            to_record[interface["NetworkInterfaceId"]] = value

        with aws_errors("isolating %s" % instance_id):
            # Record first, then change: a failure halfway still leaves
            # everything restore() needs.
            for interface_id, value in to_record.items():
                self.ec2.create_tags(
                    Resources=[interface_id],
                    Tags=[{"Key": TAG_ORIGINAL_GROUPS, "Value": value}],
                )
            for interface in interfaces:
                self.ec2.modify_network_interface_attribute(
                    NetworkInterfaceId=interface["NetworkInterfaceId"],
                    Groups=[group_id],
                )
            # Tagged last, so a failed attempt is retried on the next alert
            # instead of being reported as "already isolated".
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.ec2.create_tags(
                Resources=[instance_id],
                Tags=[{"Key": TAG_QUARANTINED,
                       "Value": ("%s %s" % (stamp, reason))[:_TAG_VALUE_LIMIT]}],
            )
        return "isolated with %s" % group_id

    def restore(self, instance_id: str) -> str:
        """Undo :meth:`isolate`: put the recorded security groups back."""
        instance = self._instance(instance_id)
        restored = 0
        with aws_errors("restoring %s" % instance_id):
            for interface in self._interfaces(instance_id):
                original = self._tags(interface, "TagSet").get(TAG_ORIGINAL_GROUPS)
                if not original:
                    continue
                interface_id = interface["NetworkInterfaceId"]
                self.ec2.modify_network_interface_attribute(
                    NetworkInterfaceId=interface_id, Groups=original.split(",")
                )
                self.ec2.delete_tags(
                    Resources=[interface_id], Tags=[{"Key": TAG_ORIGINAL_GROUPS}]
                )
                restored += 1
            if TAG_QUARANTINED in self._tags(instance):
                self.ec2.delete_tags(
                    Resources=[instance_id], Tags=[{"Key": TAG_QUARANTINED}]
                )
        if not restored:
            raise Skipped("instance was not isolated by SentinelHub")
        return "restored security groups on %d interface(s)" % restored

    def stop(self, instance_id: str) -> str:
        """Stop (not terminate) an instance."""
        self._guard("stop", self._instance(instance_id))
        with aws_errors("stopping %s" % instance_id):
            self.ec2.stop_instances(InstanceIds=[instance_id])
        return "stop requested"
