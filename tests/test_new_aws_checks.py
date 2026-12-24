from pathlib import Path
import pytest

from cspm.engine.rule import RuleEngine
from cspm.graph.attack_paths import build_graph, find_attack_paths
from cspm.models import Resource
from cspm.scoring.posture import calculate_posture_score

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def test_unattached_security_group_lowers_risk() -> None:
    engine = RuleEngine.from_directory(RULES_DIR)
    # Open security group that is unattached
    sg_unattached = Resource(
        id="arn:aws:ec2:us-east-1:123456789012:security-group/sg-open-unattached",
        provider="aws",
        type="security_group",
        name="sg-open-unattached",
        region="us-east-1",
        config={
            "ingress_rules": [
                {"protocol": "tcp", "port": 22, "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}
            ],
            "is_attached": False,
        },
        tags={},
    )
    # Open security group that is attached
    sg_attached = Resource(
        id="arn:aws:ec2:us-east-1:123456789012:security-group/sg-open-attached",
        provider="aws",
        type="security_group",
        name="sg-open-attached",
        region="us-east-1",
        config={
            "ingress_rules": [
                {"protocol": "tcp", "port": 22, "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}
            ],
            "is_attached": True,
        },
        tags={},
    )

    findings_unattached = engine.evaluate_resource(sg_unattached)
    findings_attached = engine.evaluate_resource(sg_attached)

    assert len(findings_unattached) > 0
    assert len(findings_attached) > 0

    f_unatt = next(f for f in findings_unattached if "22" in f.rule_id or "ssh" in f.rule_id)
    f_att = next(f for f in findings_attached if "22" in f.rule_id or "ssh" in f.rule_id)

    # Risk level lowered one level (e.g. HIGH -> MEDIUM)
    assert f_unatt.severity == "MEDIUM"
    assert f_att.severity == "HIGH"
    assert "not attached to any resource right now" in f_unatt.what_is_wrong


def test_new_aws_rules_evaluation() -> None:
    engine = RuleEngine.from_directory(RULES_DIR)

    # 1. IAM password policy weak / missing
    acc = Resource(
        id="arn:aws:::account/123456789012",
        provider="aws",
        type="aws_account",
        name="account",
        region="us-east-1",
        config={
            "password_policy_configured": False,
            "password_policy_weak": True,
            "ebs_encryption_enabled": False,
            "guardduty_enabled": False,
            "trail_count": 0,
            "is_enabled": False,
        },
        tags={},
    )
    acc_findings = engine.evaluate_resource(acc)
    acc_rules = {f.rule_id for f in acc_findings}
    assert "iam-password-policy-weak" in acc_rules
    assert "ebs-default-encryption-disabled" in acc_rules
    assert "guardduty-not-enabled" in acc_rules

    # 2. Access keys older than 90 days & unused 45 days
    user = Resource(
        id="arn:aws:iam::123456789012:user/old-keys-user",
        provider="aws",
        type="iam_user",
        name="old-keys-user",
        region="global",
        config={
            "has_active_access_key": True,
            "has_keys_older_than_90_days": True,
            "has_keys_unused_45_days": True,
            "mfa_enabled": True,
            "password_enabled": False,
        },
        tags={},
    )
    user_findings = engine.evaluate_resource(user)
    user_rules = {f.rule_id for f in user_findings}
    assert "iam-access-keys-older-than-90-days" in user_rules
    assert "iam-access-keys-unused-45-days" in user_rules

    # 3. Default SG allows traffic
    default_sg = Resource(
        id="arn:aws:ec2:us-east-1:123456789012:security-group/sg-default",
        provider="aws",
        type="security_group",
        name="default",
        region="us-east-1",
        config={
            "is_default_sg": True,
            "ingress_rules": [{"protocol": "-1", "port": -1, "cidr": "0.0.0.0/0"}],
        },
        tags={},
    )
    sg_findings = engine.evaluate_resource(default_sg)
    sg_rules = {f.rule_id for f in sg_findings}
    assert "sg-default-allows-traffic" in sg_rules

    # 4. VPC flow logs disabled
    vpc = Resource(
        id="arn:aws:ec2:us-east-1:123456789012:vpc/vpc-123",
        provider="aws",
        type="vpc",
        name="vpc-123",
        region="us-east-1",
        config={"flow_logs_enabled": False},
        tags={},
    )
    vpc_findings = engine.evaluate_resource(vpc)
    vpc_rules = {f.rule_id for f in vpc_findings}
    assert "vpc-flow-logs-disabled" in vpc_rules

    # 5. S3 versioning & access logging off
    bucket = Resource(
        id="arn:aws:s3:::my-test-bucket",
        provider="aws",
        type="s3_bucket",
        name="my-test-bucket",
        region="us-east-1",
        config={
            "public_access_block_enabled": True,
            "encryption_enabled": True,
            "versioning_enabled": False,
            "logging_enabled": False,
        },
        tags={},
    )
    s3_findings = engine.evaluate_resource(bucket)
    s3_rules = {f.rule_id for f in s3_findings}
    assert "s3-versioning-logging-disabled" in s3_rules

    # 6. EC2 IMDSv1 enabled
    instance = Resource(
        id="arn:aws:ec2:us-east-1:123456789012:instance/i-123",
        provider="aws",
        type="ec2_instance",
        name="web-inst",
        region="us-east-1",
        config={"imdsv2_required": False, "http_tokens": "optional"},
        tags={},
    )
    inst_findings = engine.evaluate_resource(instance)
    inst_rules = {f.rule_id for f in inst_findings}
    assert "ec2-imdsv1-enabled" in inst_rules


def test_attack_paths_identity_and_leaked_keys() -> None:
    resources = [
        # Exposed EC2 -> instance role -> reachable sensitive S3
        Resource(
            id="arn:aws:ec2:us-east-1:123456789012:instance/i-web",
            provider="aws",
            type="ec2_instance",
            name="i-web",
            region="us-east-1",
            config={
                "has_public_ip": True,
                "security_groups": ["arn:aws:ec2:us-east-1:123456789012:security-group/sg-web"],
                "iam_role": "arn:aws:iam::123456789012:role/web-role",
            },
            tags={},
        ),
        Resource(
            id="arn:aws:ec2:us-east-1:123456789012:security-group/sg-web",
            provider="aws",
            type="security_group",
            name="sg-web",
            region="us-east-1",
            config={
                "ingress_rules": [{"protocol": "tcp", "port": 80, "cidr": "0.0.0.0/0"}],
            },
            tags={},
        ),
        Resource(
            id="arn:aws:iam::123456789012:role/web-role",
            provider="aws",
            type="iam_role",
            name="web-role",
            region="global",
            config={
                "has_admin_policy": True,
            },
            tags={},
        ),
        # IAM user with active keys and wildcard policy
        Resource(
            id="arn:aws:iam::123456789012:user/leaked-key-user",
            provider="aws",
            type="iam_user",
            name="leaked-key-user",
            region="global",
            config={
                "has_active_access_key": True,
                "has_admin_policy": True,
            },
            tags={},
        ),
        # Sensitive S3 bucket with data-classification=sensitive
        Resource(
            id="arn:aws:s3:::sensitive-data-bucket",
            provider="aws",
            type="s3_bucket",
            name="sensitive-data-bucket",
            region="us-east-1",
            config={
                "public_access_block_enabled": True,
                "encryption_enabled": True,
            },
            tags={"data-classification": "sensitive"},
        ),
    ]

    report = find_attack_paths(resources)
    assert len(report.paths) >= 2

    path_node_names = [[n.name for n in p.nodes] for p in report.paths]

    # Verify EC2 -> role -> S3 path exists
    ec2_role_s3 = [
        names for names in path_node_names
        if "i-web" in names and "web-role" in names and "sensitive-data-bucket" in names
    ]
    assert len(ec2_role_s3) > 0, "Expected Internet->EC2->role->S3 attack path"
    assert ec2_role_s3[0][0] == "Internet"

    # Verify leaked IAM keys -> S3 path exists
    user_s3 = [
        (p, names) for p, names in zip(report.paths, path_node_names)
        if "leaked-key-user" in names and "sensitive-data-bucket" in names
    ]
    assert len(user_s3) > 0, "Expected Internet->IAM user->S3 leaked-keys path"
    p_user, u_nodes = user_s3[0]
    assert u_nodes[0] == "Internet"
    assert "leaked-key-user" in u_nodes
    # break_the_chain mentions rotating keys since user is the chokepoint
    assert "Rotate or deactivate" in p_user.break_the_chain or "Detach" in p_user.break_the_chain
