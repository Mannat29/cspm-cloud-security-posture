import json
import os
from pathlib import Path
from typing import Any

from cspm.collectors.base import BaseCollector
from cspm.models import Resource


def resolve_azure_fixture_path(fixture_path: str | Path | None = None) -> Path | None:
    if fixture_path:
        return Path(fixture_path)
    env_path = os.environ.get("CSPM_AZURE_FIXTURE_PATH") or os.environ.get("AZURE_FIXTURE_PATH")
    if env_path:
        return Path(env_path)
    gen_path = os.environ.get("CSPM_FIXTURE_PATH") or os.environ.get("FIXTURE_PATH")
    if gen_path and "azure" in gen_path.lower():
        return Path(gen_path)
    default_path = Path(__file__).resolve().parent.parent.parent / "fixtures" / "azure_insecure.json"
    if default_path.exists():
        return default_path
    return None


class AzureBaseCollector(BaseCollector):
    def __init__(
        self,
        fixture_path: str | Path | None = None,
        subscription_id: str | None = None,
        region_name: str = "eastus",
    ) -> None:
        super().__init__(fixture_path=fixture_path, region_name=region_name)
        self.subscription_id: str | None = (
            subscription_id or os.environ.get("AZURE_SUBSCRIPTION_ID")
        )

    def is_fixture(self) -> bool:
        if self.fixture_path is not None:
            return True
        if os.environ.get("CSPM_AZURE_FIXTURE_PATH") or os.environ.get("AZURE_FIXTURE_PATH"):
            return True
        gen_path = os.environ.get("CSPM_FIXTURE_PATH") or os.environ.get("FIXTURE_PATH")
        if gen_path and "azure" in gen_path.lower():
            return True
        flag = os.environ.get("CSPM_FIXTURE_MODE", os.environ.get("FIXTURE_MODE", "")).lower()
        if flag in ("1", "true", "yes", "on"):
            return True
        if not (self.subscription_id and (os.environ.get("AZURE_CLIENT_ID") or os.environ.get("AZURE_TENANT_ID"))):
            return True
        return False

    def load_fixture(self, path: str | Path | None = None) -> list[Resource]:
        target = Path(path) if path else resolve_azure_fixture_path(self.fixture_path)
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
        if self.target_resource_types:
            return [r for r in resources if r.type in self.target_resource_types]
        return resources


class AzureStorageCollector(AzureBaseCollector):
    target_resource_types = {"storage_account"}

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        try:
            from azure.identity import DefaultAzureCredential  # type: ignore[import-untyped]
            from azure.mgmt.storage import StorageManagementClient  # type: ignore[import-untyped]

            if not self.subscription_id:
                return []
            credential = DefaultAzureCredential()
            client = StorageManagementClient(credential, self.subscription_id)
            resources: list[Resource] = []

            for account in client.storage_accounts.list():
                rg_name = account.id.split("/resourceGroups/")[1].split("/")[0] if "/resourceGroups/" in account.id else ""
                blob_soft_delete = False
                try:
                    props = client.blob_services.get_service_properties(rg_name, account.name)
                    if props.delete_retention_policy and props.delete_retention_policy.enabled:
                        blob_soft_delete = True
                except Exception:
                    blob_soft_delete = False

                config: dict[str, Any] = {
                    "enable_https_traffic_only": getattr(account, "enable_https_traffic_only", True),
                    "minimum_tls_version": getattr(account, "minimum_tls_version", "TLS1_2"),
                    "allow_blob_public_access": getattr(account, "allow_blob_public_access", False),
                    "blob_soft_delete_enabled": blob_soft_delete,
                }
                resources.append(
                    Resource(
                        id=account.id,
                        provider="azure",
                        type="storage_account",
                        name=account.name,
                        region=getattr(account, "location", self.region_name),
                        config=config,
                        tags=dict(getattr(account, "tags", {}) or {}),
                    )
                )
            return resources
        except Exception:
            return []


class AzureNSGCollector(AzureBaseCollector):
    target_resource_types = {"network_security_group"}

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        try:
            from azure.identity import DefaultAzureCredential  # type: ignore[import-untyped]
            from azure.mgmt.network import NetworkManagementClient  # type: ignore[import-untyped]

            if not self.subscription_id:
                return []
            credential = DefaultAzureCredential()
            client = NetworkManagementClient(credential, self.subscription_id)
            resources: list[Resource] = []

            for nsg in client.network_security_groups.list_all():
                rules: list[dict[str, Any]] = []
                for r in (nsg.security_rules or []):
                    port_str = getattr(r, "destination_port_range", "*") or "*"
                    port_val: Any = int(port_str) if port_str.isdigit() else port_str
                    rules.append(
                        {
                            "name": r.name,
                            "direction": getattr(r, "direction", "Inbound"),
                            "access": getattr(r, "access", "Allow"),
                            "protocol": getattr(r, "protocol", "*"),
                            "destination_port": port_val,
                            "destination_port_range": port_str,
                            "source_address_prefix": getattr(r, "source_address_prefix", "*"),
                        }
                    )

                resources.append(
                    Resource(
                        id=nsg.id,
                        provider="azure",
                        type="network_security_group",
                        name=nsg.name,
                        region=getattr(nsg, "location", self.region_name),
                        config={"security_rules": rules},
                        tags=dict(getattr(nsg, "tags", {}) or {}),
                    )
                )
            return resources
        except Exception:
            return []


class AzureRoleAssignmentCollector(AzureBaseCollector):
    target_resource_types = {"role_assignment"}

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        try:
            from azure.identity import DefaultAzureCredential  # type: ignore[import-untyped]
            from azure.mgmt.authorization import AuthorizationManagementClient  # type: ignore[import-untyped]

            if not self.subscription_id:
                return []
            credential = DefaultAzureCredential()
            client = AuthorizationManagementClient(credential, self.subscription_id)
            resources: list[Resource] = []

            for ra in client.role_assignments.list():
                scope = getattr(ra, "scope", "") or ""
                scope_type = "subscription" if scope.endswith(self.subscription_id) else "resource_group" if "/resourceGroups/" in scope else "resource"
                role_def_id = getattr(ra, "role_definition_id", "")
                role_name = ""
                try:
                    role_def = client.role_definitions.get_by_id(role_def_id)
                    role_name = getattr(role_def, "role_name", "")
                except Exception:
                    role_name = "Unknown"

                config: dict[str, Any] = {
                    "role_definition_name": role_name,
                    "scope": scope,
                    "scope_type": scope_type,
                    "principal_id": getattr(ra, "principal_id", ""),
                    "principal_type": getattr(ra, "principal_type", "User"),
                    "is_excessive": (role_name == "Owner" and scope_type == "subscription"),
                }
                resources.append(
                    Resource(
                        id=ra.id,
                        provider="azure",
                        type="role_assignment",
                        name=ra.name,
                        region="global",
                        config=config,
                        tags={},
                    )
                )
            return resources
        except Exception:
            return []


class AzureCollector(AzureBaseCollector):
    """Azure resource collector aggregating individual Azure service collectors."""

    def __init__(
        self,
        fixture_path: str | Path | None = None,
        subscription_id: str | None = None,
        region_name: str = "eastus",
    ) -> None:
        super().__init__(
            fixture_path=fixture_path,
            subscription_id=subscription_id,
            region_name=region_name,
        )

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        collectors: list[AzureBaseCollector] = [
            AzureStorageCollector(
                subscription_id=self.subscription_id,
                region_name=self.region_name,
            ),
            AzureNSGCollector(
                subscription_id=self.subscription_id,
                region_name=self.region_name,
            ),
            AzureRoleAssignmentCollector(
                subscription_id=self.subscription_id,
                region_name=self.region_name,
            ),
        ]

        resources: list[Resource] = []
        for collector in collectors:
            resources.extend(collector.collect())
        return resources


# Common aliases
StorageAccountCollector = AzureStorageCollector
NSGCollector = AzureNSGCollector
NetworkSecurityGroupCollector = AzureNSGCollector
RoleAssignmentCollector = AzureRoleAssignmentCollector
