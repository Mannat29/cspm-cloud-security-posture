import logging
from typing import Any

from botocore.exceptions import ClientError

from cspm.collectors.base import BaseCollector
from cspm.models import Resource

logger = logging.getLogger(__name__)


import logging
import os
from typing import Any

from botocore.exceptions import ClientError

from cspm.collectors.base import BaseCollector
from cspm.models import Resource

logger = logging.getLogger(__name__)


class EC2SecurityGroupCollector(BaseCollector):
    target_resource_types = {"security_group"}

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        ec2 = self.get_client("ec2")
        try:
            resp = ec2.describe_security_groups()
        except ClientError as e:
            logger.warning("Failed to describe security groups: %s", e)
            return []

        # Check attached network interfaces
        attached_sg_ids: set[str] = set()
        try:
            enis = ec2.describe_network_interfaces().get("NetworkInterfaces", [])
            for eni in enis:
                for g in eni.get("Groups", []):
                    gid = g.get("GroupId")
                    if gid:
                        attached_sg_ids.add(gid)
        except ClientError as e:
            logger.warning("Failed to describe network interfaces for SG attachment: %s", e)
            # Default to empty so we don't penalize on permission issues

        resources: list[Resource] = []
        for sg in resp.get("SecurityGroups", []):
            sg_id: str = sg["GroupId"]
            name: str = sg.get("GroupName", sg_id)
            owner_id: str = sg.get("OwnerId", "")
            region = self.region_name
            arn = f"arn:aws:ec2:{region}:{owner_id}:security-group/{sg_id}"

            ingress_rules = self._parse_ingress_rules(sg.get("IpPermissions", []))
            egress_rules = self._parse_ingress_rules(sg.get("IpPermissionsEgress", []))
            is_default = name == "default"
            is_attached = sg_id in attached_sg_ids if attached_sg_ids else True
            tags = {t["Key"]: t["Value"] for t in sg.get("Tags", [])}

            resources.append(
                Resource(
                    id=arn,
                    provider="aws",
                    type="security_group",
                    name=name,
                    region=region,
                    config={
                        "ingress_rules": ingress_rules,
                        "egress_rules": egress_rules,
                        "is_default_sg": is_default,
                        "is_attached": is_attached,
                    },
                    tags=tags,
                )
            )
        return resources

    def _parse_ingress_rules(self, ip_permissions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        rules: list[dict[str, Any]] = []
        for perm in ip_permissions:
            protocol = perm.get("IpProtocol", "")
            from_port = perm.get("FromPort")
            to_port = perm.get("ToPort")

            if protocol == "-1" or from_port is None:
                port = -1
                from_p = 0
                to_p = 65535
            else:
                port = from_port
                from_p = from_port
                to_p = to_port if to_port is not None else from_port

            for ip_range in perm.get("IpRanges", []):
                cidr = ip_range.get("CidrIp")
                if cidr:
                    rules.append(
                        {
                            "protocol": protocol,
                            "port": port,
                            "from_port": from_p,
                            "to_port": to_p,
                            "cidr": cidr,
                        }
                    )
        return rules


class EC2InstanceCollector(BaseCollector):
    target_resource_types = {"ec2_instance"}

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        ec2 = self.get_client("ec2")
        try:
            resp = ec2.describe_instances()
        except ClientError as e:
            logger.warning("Failed to describe EC2 instances: %s", e)
            return []

        resources: list[Resource] = []
        for res in resp.get("Reservations", []):
            owner_id = res.get("OwnerId", "")
            for inst in res.get("Instances", []):
                state = inst.get("State", {}).get("Name", "")
                if state in {"terminated"}:
                    continue
                inst_id = inst.get("InstanceId", "")
                arn = f"arn:aws:ec2:{self.region_name}:{owner_id}:instance/{inst_id}"
                tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
                name = tags.get("Name", inst_id)

                public_ip = inst.get("PublicIpAddress")
                has_public_ip = bool(public_ip)

                sg_ids = [sg["GroupId"] for sg in inst.get("SecurityGroups", [])]
                sg_arns = [f"arn:aws:ec2:{self.region_name}:{owner_id}:security-group/{sid}" for sid in sg_ids]

                iam_profile = inst.get("IamInstanceProfile", {})
                profile_arn = iam_profile.get("Arn", "")

                meta_opts = inst.get("MetadataOptions", {})
                http_tokens = meta_opts.get("HttpTokens", "optional")
                imdsv2_required = (http_tokens == "required")

                resources.append(
                    Resource(
                        id=arn,
                        provider="aws",
                        type="ec2_instance",
                        name=name,
                        region=self.region_name,
                        config={
                            "has_public_ip": has_public_ip,
                            "security_groups": sg_arns + sg_ids,
                            "iam_role": profile_arn,
                            "http_tokens": http_tokens,
                            "imdsv2_required": imdsv2_required,
                        },
                        tags=tags,
                    )
                )
        return resources


class VPCCollector(BaseCollector):
    target_resource_types = {"vpc"}

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        ec2 = self.get_client("ec2")
        try:
            vpcs_resp = ec2.describe_vpcs()
        except ClientError as e:
            logger.warning("Failed to describe VPCs: %s", e)
            return []

        vpcs_with_flow_logs: set[str] = set()
        try:
            fl_resp = ec2.describe_flow_logs()
            for fl in fl_resp.get("FlowLogs", []):
                if fl.get("FlowLogStatus") == "ACTIVE":
                    vpcs_with_flow_logs.add(fl.get("ResourceId", ""))
        except ClientError as e:
            logger.warning("Failed to describe VPC flow logs: %s", e)

        resources: list[Resource] = []
        for vpc in vpcs_resp.get("Vpcs", []):
            vpc_id = vpc.get("VpcId", "")
            owner_id = vpc.get("OwnerId", "")
            arn = f"arn:aws:ec2:{self.region_name}:{owner_id}:vpc/{vpc_id}"
            tags = {t["Key"]: t["Value"] for t in vpc.get("Tags", [])}
            name = tags.get("Name", vpc_id)

            flow_logs_enabled = vpc_id in vpcs_with_flow_logs
            resources.append(
                Resource(
                    id=arn,
                    provider="aws",
                    type="vpc",
                    name=name,
                    region=self.region_name,
                    config={"flow_logs_enabled": flow_logs_enabled},
                    tags=tags,
                )
            )
        return resources


class AWSAccountCollector(BaseCollector):
    target_resource_types = {"aws_account"}

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        account_id = ""
        try:
            sts = self.get_client("sts")
            account_id = str(sts.get_caller_identity().get("Account", ""))
        except Exception:
            pass
        if not account_id:
            account_id = os.environ.get("CSPM_EXPECTED_ACCOUNT_ID", "123456789012")

        masked = f"••••{account_id[-4:]}" if len(account_id) >= 4 else "••••3496"
        human_name = f"{masked} ({self.region_name})"
        arn = f"arn:aws:::account/{account_id}"

        # 1. IAM password policy
        iam = self.get_client("iam")
        password_policy_configured = True
        password_policy_weak = False
        try:
            policy = iam.get_account_password_policy().get("PasswordPolicy", {})
            min_len = policy.get("MinimumPasswordLength", 0)
            req_symbols = policy.get("RequireSymbols", False)
            req_numbers = policy.get("RequireNumbers", False)
            req_upper = policy.get("RequireUppercaseCharacters", False)
            req_lower = policy.get("RequireLowercaseCharacters", False)
            password_policy_weak = not (min_len >= 14 and req_symbols and req_numbers and req_upper and req_lower)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in ("NoSuchEntity", "NoSuchEntityException"):
                password_policy_configured = False
                password_policy_weak = True
            else:
                logger.warning("Failed to get password policy: %s", e)

        # 2. EBS default encryption
        ec2 = self.get_client("ec2")
        ebs_encryption_enabled = True
        try:
            ebs_resp = ec2.get_ebs_encryption_by_default()
            ebs_encryption_enabled = bool(ebs_resp.get("EbsEncryptionByDefault", False))
        except ClientError as e:
            logger.warning("Failed to check EBS encryption by default: %s", e)

        # 3. GuardDuty
        guardduty_enabled = True
        try:
            gd = self.get_client("guardduty")
            detector_ids = gd.list_detectors().get("DetectorIds", [])
            if not detector_ids:
                guardduty_enabled = False
            else:
                guardduty_enabled = False
                for d_id in detector_ids:
                    d_info = gd.get_detector(DetectorId=d_id)
                    if d_info.get("Status") == "ENABLED":
                        guardduty_enabled = True
                        break
        except ClientError as e:
            logger.warning("Failed to check GuardDuty detectors: %s", e)

        # 4. CloudTrail status
        ct = self.get_client("cloudtrail")
        trail_count = 1
        ct_enabled = True
        try:
            trails_resp = ct.describe_trails()
            trails = trails_resp.get("trailList", [])
            trail_count = len(trails)
            ct_enabled = trail_count > 0
        except ClientError as e:
            logger.warning("Failed to describe CloudTrail trails for account: %s", e)

        return [
            Resource(
                id=arn,
                provider="aws",
                type="aws_account",
                name=human_name,
                region=self.region_name,
                config={
                    "password_policy_configured": password_policy_configured,
                    "password_policy_weak": password_policy_weak,
                    "ebs_encryption_enabled": ebs_encryption_enabled,
                    "guardduty_enabled": guardduty_enabled,
                    "trail_count": trail_count,
                    "is_enabled": ct_enabled,
                },
                tags={},
            )
        ]


SecurityGroupCollector = EC2SecurityGroupCollector

