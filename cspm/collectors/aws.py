import json
import os
from pathlib import Path
from typing import Any

from cspm.collectors.base import BaseCollector, resolve_fixture_path
from cspm.collectors.cloudtrail import CloudTrailCollector
from cspm.collectors.ec2 import (
    AWSAccountCollector,
    EC2InstanceCollector,
    EC2SecurityGroupCollector,
    VPCCollector,
)
from cspm.collectors.iam import IAMCollector
from cspm.collectors.rds import RDSCollector
from cspm.collectors.s3 import S3Collector
from cspm.models import Resource


class AWSCollector(BaseCollector):
    """AWS resource collector aggregating individual service collectors."""

    def __init__(
        self,
        fixture_path: str | Path | None = None,
        region_name: str = "us-east-1",
        endpoint_url: str | None = None,
        boto3_session: Any | None = None,
    ) -> None:
        super().__init__(
            fixture_path=fixture_path,
            region_name=region_name,
            endpoint_url=endpoint_url,
            boto3_session=boto3_session,
        )

    def verify_account_safety(self) -> str:
        try:
            sts = self.get_client("sts")
            identity = sts.get_caller_identity()
            account_id = str(identity.get("Account", ""))
        except Exception as e:
            raise ValueError(f"Failed to verify account identity via STS: {e}") from e

        expected = os.environ.get("CSPM_EXPECTED_ACCOUNT_ID")
        if expected and account_id != expected:
            raise ValueError(
                f"Account safety check failed: caller account '{account_id}' does not match expected '{expected}'"
            )
        elif not expected and self.boto3_session is None and not self.is_fixture():
            raise ValueError("CSPM_EXPECTED_ACCOUNT_ID environment variable is missing")
        return account_id

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        self.verify_account_safety()

        collectors = [
            S3Collector(region_name=self.region_name, endpoint_url=self.endpoint_url, boto3_session=self.boto3_session),
            IAMCollector(region_name=self.region_name, endpoint_url=self.endpoint_url, boto3_session=self.boto3_session),
            EC2SecurityGroupCollector(region_name=self.region_name, endpoint_url=self.endpoint_url, boto3_session=self.boto3_session),
            EC2InstanceCollector(region_name=self.region_name, endpoint_url=self.endpoint_url, boto3_session=self.boto3_session),
            VPCCollector(region_name=self.region_name, endpoint_url=self.endpoint_url, boto3_session=self.boto3_session),
            RDSCollector(region_name=self.region_name, endpoint_url=self.endpoint_url, boto3_session=self.boto3_session),
            CloudTrailCollector(region_name=self.region_name, endpoint_url=self.endpoint_url, boto3_session=self.boto3_session),
            AWSAccountCollector(region_name=self.region_name, endpoint_url=self.endpoint_url, boto3_session=self.boto3_session),
        ]

        resources: list[Resource] = []
        for collector in collectors:
            resources.extend(collector.collect())
        return resources

    def load_fixture(self_or_path: Any, path: str | Path | None = None) -> list[Resource]:
        if isinstance(self_or_path, (str, Path)):
            target = Path(self_or_path)
        elif isinstance(self_or_path, BaseCollector):
            target = Path(path) if path else self_or_path.fixture_path
            if not target:
                target = resolve_fixture_path(self_or_path.fixture_path)
        else:
            target = Path(path) if path else resolve_fixture_path()

        if not target or not target.exists():
            return []
        with target.open("r", encoding="utf-8") as f:
            data: Any = json.load(f)
        if isinstance(data, list):
            res = [Resource(**item) for item in data]
        elif isinstance(data, dict) and "resources" in data:
            res = [Resource(**item) for item in data["resources"]]
        else:
            return []
        for r in res:
            if r.type == "iam_user" and r.name != "root":
                r.config.setdefault("password_enabled", True)
        return res
