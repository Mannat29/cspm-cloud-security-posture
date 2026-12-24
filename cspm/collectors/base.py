import json
import os
from pathlib import Path
from typing import Any

import boto3

from cspm.models import Resource


def get_localstack_endpoint(endpoint_url: str | None = None) -> str | None:
    return (
        endpoint_url
        or os.environ.get("LOCALSTACK_ENDPOINT_URL")
        or os.environ.get("AWS_ENDPOINT_URL")
        or os.environ.get("LOCALSTACK_URL")
    )


def is_fixture_mode(fixture_path: str | Path | None = None) -> bool:
    if fixture_path is not None:
        return True
    flag = os.environ.get("CSPM_FIXTURE_MODE", os.environ.get("FIXTURE_MODE", "")).lower()
    if flag in ("1", "true", "yes", "on"):
        return True
    return bool(os.environ.get("CSPM_FIXTURE_PATH") or os.environ.get("FIXTURE_PATH"))


def resolve_fixture_path(fixture_path: str | Path | None = None) -> Path | None:
    if fixture_path:
        return Path(fixture_path)
    env_path = os.environ.get("CSPM_FIXTURE_PATH") or os.environ.get("FIXTURE_PATH")
    if env_path:
        return Path(env_path)
    default_path = Path(__file__).resolve().parent.parent.parent / "fixtures" / "aws_insecure.json"
    if default_path.exists():
        return default_path
    return None


class BaseCollector:
    target_resource_types: set[str] = set()

    def __init__(
        self,
        fixture_path: str | Path | None = None,
        region_name: str = "us-east-1",
        endpoint_url: str | None = None,
        boto3_session: Any | None = None,
    ) -> None:
        self.fixture_path: Path | None = Path(fixture_path) if fixture_path else None
        self.boto3_session: Any | None = boto3_session
        if boto3_session and hasattr(boto3_session, "region_name") and boto3_session.region_name:
            self.region_name: str = boto3_session.region_name
        else:
            env_region = os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION")
            self.region_name: str = env_region if (env_region and region_name == "us-east-1") else region_name
        self.endpoint_url: str | None = get_localstack_endpoint(endpoint_url)

    def is_fixture(self) -> bool:
        if self.boto3_session is not None:
            return False
        return is_fixture_mode(self.fixture_path)

    def load_fixture(self, path: str | Path | None = None) -> list[Resource]:
        target = Path(path) if path else resolve_fixture_path(self.fixture_path)
        if not target or not target.exists():
            return []
        with target.open("r", encoding="utf-8") as f:
            data: Any = json.load(f)
        raw_items: list[dict[str, Any]] = []
        if isinstance(data, list):
            raw_items = data
        elif isinstance(data, dict) and "resources" in data:
            raw_items = data["resources"]

        resources = [Resource(**item) for item in raw_items]
        for r in resources:
            if r.type == "iam_user" and r.name != "root":
                r.config.setdefault("password_enabled", True)
        if self.target_resource_types:
            filtered = [r for r in resources if r.type in self.target_resource_types]
            return filtered if filtered else resources
        return resources

    def get_client(self, service_name: str) -> Any:
        if self.boto3_session is not None:
            kwargs: dict[str, Any] = {}
            if self.region_name and service_name != "iam":
                kwargs["region_name"] = self.region_name
            if self.endpoint_url:
                kwargs["endpoint_url"] = self.endpoint_url
            return self.boto3_session.client(service_name, **kwargs)

        profile = os.environ.get("AWS_PROFILE")
        region = os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION") or self.region_name
        session = boto3.Session(profile_name=profile, region_name=region)

        kwargs: dict[str, Any] = {}
        if region and service_name != "iam":
            kwargs["region_name"] = region
        if self.endpoint_url:
            kwargs["endpoint_url"] = self.endpoint_url

        if (self.is_fixture() or self.endpoint_url) and not profile:
            if not os.environ.get("AWS_ACCESS_KEY_ID"):
                kwargs.setdefault("aws_access_key_id", "test")
            if not os.environ.get("AWS_SECRET_ACCESS_KEY"):
                kwargs.setdefault("aws_secret_access_key", "test")

        return session.client(service_name, **kwargs)

    def collect(self) -> list[Resource]:
        raise NotImplementedError
