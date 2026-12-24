import json
import os
from pathlib import Path

import boto3
from moto import mock_aws
import pytest

from cspm.collectors import (
    AWSCollector,
    CloudTrailCollector,
    EC2SecurityGroupCollector,
    IAMCollector,
    RDSCollector,
    S3Collector,
    SecurityGroupCollector,
)
from cspm.models import Resource

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


@mock_aws
def test_s3_collector_moto() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="secure-bucket")
    s3.put_public_access_block(
        Bucket="secure-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket="secure-bucket",
        ServerSideEncryptionConfiguration={
            "Rules": [
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
            ]
        },
    )

    s3.create_bucket(Bucket="insecure-bucket")
    s3.put_bucket_acl(Bucket="insecure-bucket", ACL="public-read")

    collector = S3Collector(region_name="us-east-1")
    resources = collector.collect()

    assert len(resources) == 2
    res_map = {r.name: r for r in resources}

    secure_res = res_map["secure-bucket"]
    assert isinstance(secure_res, Resource)
    assert secure_res.type == "s3_bucket"
    assert secure_res.config["public_access_block_enabled"] is True
    assert secure_res.config["encryption_enabled"] is True
    assert secure_res.config["acl_allows_public"] is False

    insecure_res = res_map["insecure-bucket"]
    assert insecure_res.config["public_access_block_enabled"] is False
    assert insecure_res.config["encryption_enabled"] is False
    assert insecure_res.config["acl_allows_public"] is True


@mock_aws
def test_iam_collector_moto() -> None:
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="admin-user")
    iam.create_access_key(UserName="admin-user")
    admin_policy_doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    policy = iam.create_policy(
        PolicyName="AdministratorAccess",
        PolicyDocument=json.dumps(admin_policy_doc),
    )
    iam.attach_user_policy(
        UserName="admin-user",
        PolicyArn=policy["Policy"]["Arn"],
    )

    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole",
            }
        ],
    }
    iam.create_role(
        RoleName="wildcard-role",
        AssumeRolePolicyDocument=json.dumps(trust_policy),
    )

    collector = IAMCollector(region_name="us-east-1")
    resources = collector.collect()
    assert len(resources) >= 2

    user_res = next(r for r in resources if r.name == "admin-user")
    assert user_res.type == "iam_user"
    assert user_res.region == "global"
    assert user_res.config["has_active_access_key"] is True
    assert user_res.config["has_admin_policy"] is True
    assert user_res.config["mfa_enabled"] is False

    role_res = next(r for r in resources if r.name == "wildcard-role")
    assert role_res.type == "iam_role"
    assert role_res.region == "global"
    assert role_res.config["trust_wildcard_principal"] is True


@mock_aws
def test_ec2_security_group_collector_moto() -> None:
    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(GroupName="web-sg", Description="Web security group")
    sg_id = sg["GroupId"]

    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
        ],
    )

    collector = EC2SecurityGroupCollector(region_name="us-east-1")
    resources = collector.collect()
    assert len(resources) >= 1

    web_sg = next(r for r in resources if r.name == "web-sg")
    assert web_sg.type == "security_group"
    assert web_sg.region == "us-east-1"
    rules = web_sg.config["ingress_rules"]
    assert len(rules) == 2
    ports = {r["port"] for r in rules}
    assert 22 in ports
    assert 80 in ports
    assert all(r["cidr"] == "0.0.0.0/0" for r in rules)


@mock_aws
def test_rds_collector_moto() -> None:
    rds = boto3.client("rds", region_name="us-east-1")
    rds.create_db_instance(
        DBInstanceIdentifier="prod-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        PubliclyAccessible=True,
        StorageEncrypted=False,
    )

    collector = RDSCollector(region_name="us-east-1")
    resources = collector.collect()
    assert len(resources) == 1

    db_res = resources[0]
    assert db_res.type == "rds_instance"
    assert db_res.name == "prod-db"
    assert db_res.config["engine"] == "postgres"
    assert db_res.config["publicly_accessible"] is True
    assert db_res.config["storage_encrypted"] is False


@mock_aws
def test_cloudtrail_collector_moto() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="audit-logs-bucket")

    ct = boto3.client("cloudtrail", region_name="us-east-1")
    ct.create_trail(
        Name="main-audit-trail",
        S3BucketName="audit-logs-bucket",
        IsMultiRegionTrail=True,
        EnableLogFileValidation=True,
    )

    collector = CloudTrailCollector(region_name="us-east-1")
    resources = collector.collect()
    assert len(resources) == 1

    trail_res = resources[0]
    assert trail_res.type == "cloudtrail_trail"
    assert trail_res.name == "main-audit-trail"
    assert trail_res.config["is_multi_region_trail"] is True
    assert trail_res.config["log_file_validation_enabled"] is True


def test_fixture_mode_via_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CSPM_FIXTURE_MODE", "true")
    monkeypatch.setenv("CSPM_FIXTURE_PATH", str(FIXTURES_DIR / "aws_insecure.json"))

    s3_collector = S3Collector()
    s3_resources = s3_collector.collect()
    assert len(s3_resources) > 0
    assert all(r.type == "s3_bucket" for r in s3_resources)

    aws_collector = AWSCollector()
    all_resources = aws_collector.collect()
    assert len(all_resources) >= 10


def test_localstack_endpoint_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOCALSTACK_ENDPOINT_URL", "http://localhost:4566")

    collector = S3Collector()
    assert collector.endpoint_url == "http://localhost:4566"

    custom_collector = RDSCollector(endpoint_url="http://custom:4566")
    assert custom_collector.endpoint_url == "http://custom:4566"
