import json
import logging
from typing import Any

from botocore.exceptions import ClientError

from cspm.collectors.base import BaseCollector
from cspm.models import Resource

logger = logging.getLogger(__name__)


class S3Collector(BaseCollector):
    target_resource_types = {"s3_bucket"}

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        s3 = self.get_client("s3")
        try:
            response = s3.list_buckets()
        except ClientError as e:
            logger.warning("Failed to list S3 buckets: %s", e)
            return []

        resources: list[Resource] = []
        for bucket in response.get("Buckets", []):
            name: str = bucket["Name"]
            region = self._get_bucket_region(s3, name)
            tags = self._get_bucket_tags(s3, name)
            tags_lower = {str(k).lower(): str(v).lower() for k, v in tags.items()}
            is_sensitive = (
                tags_lower.get("data-classification") == "sensitive"
                or tags_lower.get("dataclassification") == "sensitive"
            )
            config = {
                "public_access_block_enabled": self._check_public_access_block(s3, name),
                "encryption_enabled": self._check_encryption(s3, name),
                "acl_allows_public": self._check_acl(s3, name),
                "public_policy_allows_wildcard": self._check_policy_wildcard(s3, name),
                "versioning_enabled": self._check_versioning(s3, name),
                "logging_enabled": self._check_logging(s3, name),
                "is_sensitive": is_sensitive,
            }
            resources.append(
                Resource(
                    id=f"arn:aws:s3:::{name}",
                    provider="aws",
                    type="s3_bucket",
                    name=name,
                    region=region,
                    config=config,
                    tags=tags,
                )
            )
        return resources

    def _get_bucket_region(self, s3: Any, name: str) -> str:
        try:
            resp = s3.get_bucket_location(Bucket=name)
            loc = resp.get("LocationConstraint")
            if not loc:
                return "us-east-1"
            if loc == "EU":
                return "eu-west-1"
            return str(loc)
        except ClientError as e:
            logger.warning("Failed to get bucket location for %s: %s", name, e)
            return self.region_name

    def _get_bucket_tags(self, s3: Any, name: str) -> dict[str, str]:
        try:
            resp = s3.get_bucket_tagging(Bucket=name)
            return {t["Key"]: t["Value"] for t in resp.get("TagSet", [])}
        except ClientError as e:
            err_code = e.response.get("Error", {}).get("Code", "")
            if err_code not in ("NoSuchTagSet", "NoSuchTagSetError"):
                logger.warning("Failed to get tags for %s: %s", name, e)
            return {}

    def _check_versioning(self, s3: Any, name: str) -> bool:
        try:
            resp = s3.get_bucket_versioning(Bucket=name)
            return resp.get("Status") == "Enabled"
        except ClientError as e:
            logger.warning("Failed to get bucket versioning for %s: %s", name, e)
            return False

    def _check_logging(self, s3: Any, name: str) -> bool:
        try:
            resp = s3.get_bucket_logging(Bucket=name)
            return bool(resp.get("LoggingEnabled"))
        except ClientError as e:
            logger.warning("Failed to get bucket logging for %s: %s", name, e)
            return False

    def _check_public_access_block(self, s3: Any, name: str) -> bool:
        try:
            resp = s3.get_public_access_block(Bucket=name)
            conf = resp.get("PublicAccessBlockConfiguration", {})
            return bool(
                conf.get("BlockPublicAcls")
                and conf.get("IgnorePublicAcls")
                and conf.get("BlockPublicPolicy")
                and conf.get("RestrictPublicBuckets")
            )
        except ClientError as e:
            err_code = e.response.get("Error", {}).get("Code", "")
            if err_code != "NoSuchPublicAccessBlockConfiguration":
                logger.warning("Failed to get public access block for %s: %s", name, e)
            return False

    def _check_encryption(self, s3: Any, name: str) -> bool:
        try:
            resp = s3.get_bucket_encryption(Bucket=name)
            rules = resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            return len(rules) > 0
        except ClientError as e:
            err_code = e.response.get("Error", {}).get("Code", "")
            if err_code != "ServerSideEncryptionConfigurationNotFoundError":
                logger.warning("Failed to get encryption for %s: %s", name, e)
            return False

    def _check_acl(self, s3: Any, name: str) -> bool:
        try:
            resp = s3.get_bucket_acl(Bucket=name)
            for grant in resp.get("Grants", []):
                uri = grant.get("Grantee", {}).get("URI", "")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    return True
            return False
        except ClientError as e:
            logger.warning("Failed to get ACL for %s: %s", name, e)
            return False

    def _check_policy_wildcard(self, s3: Any, name: str) -> bool:
        try:
            resp = s3.get_bucket_policy(Bucket=name)
            policy_raw = resp.get("Policy")
            if not policy_raw:
                return False
            data = json.loads(policy_raw)
            statements = data.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]
            for stmt in statements:
                if stmt.get("Effect") != "Allow":
                    continue
                principal = stmt.get("Principal", "")
                if principal == "*":
                    return True
                if isinstance(principal, dict):
                    aws_p = principal.get("AWS", "")
                    if aws_p == "*" or (isinstance(aws_p, list) and "*" in aws_p):
                        return True
            return False
        except ClientError as e:
            err_code = e.response.get("Error", {}).get("Code", "")
            if err_code != "NoSuchBucketPolicy":
                logger.warning("Failed to get bucket policy for %s: %s", name, e)
            return False
        except json.JSONDecodeError:
            return False
