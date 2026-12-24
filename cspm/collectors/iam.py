from datetime import datetime, timezone
import json
import logging
from typing import Any

from botocore.exceptions import ClientError

from cspm.collectors.base import BaseCollector
from cspm.models import Resource

logger = logging.getLogger(__name__)


class IAMCollector(BaseCollector):
    target_resource_types = {"iam_user", "iam_role"}

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        iam = self.get_client("iam")
        resources: list[Resource] = []

        # Account ID discovery
        account_id = self._get_account_id()

        # Fetch credential report for password and MFA status
        cred_report = self._get_credential_report(iam)

        # Collect root account posture
        root_resource = self._collect_root_user(iam, account_id, cred_report)
        if root_resource:
            resources.append(root_resource)

        # Collect IAM users
        resources.extend(self._collect_users(iam, account_id, cred_report))

        # Collect IAM roles
        resources.extend(self._collect_roles(iam))

        return resources

    def _get_credential_report(self, iam: Any) -> dict[str, dict[str, Any]]:
        import csv
        import io
        import time

        report_map: dict[str, dict[str, Any]] = {}
        try:
            try:
                iam.generate_credential_report()
            except Exception:
                pass
            for _ in range(5):
                try:
                    resp = iam.get_credential_report()
                    content = resp.get("Content", b"").decode("utf-8")
                    reader = csv.DictReader(io.StringIO(content))
                    for row in reader:
                        u = row.get("user", "")
                        report_map[u] = {
                            "password_enabled": row.get("password_enabled") == "true",
                            "mfa_active": row.get("mfa_active") == "true",
                            "access_key_1_active": row.get("access_key_1_active") == "true",
                            "access_key_2_active": row.get("access_key_2_active") == "true",
                        }
                    break
                except ClientError as e:
                    if e.response.get("Error", {}).get("Code") == "ReportInProgress":
                        time.sleep(1)
                        continue
                    break
                except Exception:
                    break
        except Exception as e:
            logger.warning("Failed to get credential report: %s", e)
        return report_map

    def _get_account_id(self) -> str:
        try:
            sts = self.get_client("sts")
            return str(sts.get_caller_identity().get("Account", "123456789012"))
        except ClientError:
            return "123456789012"

    def _collect_root_user(
        self, iam: Any, account_id: str, cred_report: dict[str, dict[str, Any]] | None = None
    ) -> Resource | None:
        has_active_key = False
        mfa_enabled = False
        if cred_report and "<root_account>" in cred_report:
            root_info = cred_report["<root_account>"]
            has_active_key = root_info.get("access_key_1_active", False) or root_info.get("access_key_2_active", False)
            mfa_enabled = root_info.get("mfa_active", False)
        else:
            try:
                resp = iam.get_account_summary()
                summary: dict[str, int] = resp.get("SummaryMap", {})
                has_active_key = summary.get("AccountAccessKeysPresent", 0) > 0
                mfa_enabled = summary.get("AccountMFAEnabled", 0) > 0
            except ClientError:
                return None
        return Resource(
            id=f"arn:aws:iam::{account_id}:root",
            provider="aws",
            type="iam_user",
            name="root",
            region="global",
            config={
                "has_active_access_key": has_active_key,
                "mfa_enabled": mfa_enabled,
                "has_admin_policy": True,
            },
            tags={},
        )

    def _has_console_password(self, iam: Any, name: str, cred_report: dict[str, dict[str, Any]]) -> bool:
        if name in cred_report:
            return bool(cred_report[name].get("password_enabled", False))
        try:
            iam.get_login_profile(UserName=name)
            return True
        except ClientError:
            return False
        except Exception:
            return False

    def _collect_users(
        self, iam: Any, account_id: str, cred_report: dict[str, dict[str, Any]] | None = None
    ) -> list[Resource]:
        cr = cred_report or {}
        try:
            users_resp = iam.list_users()
        except ClientError as e:
            logger.warning("Failed to list IAM users: %s", e)
            return []

        user_resources: list[Resource] = []
        for user in users_resp.get("Users", []):
            name: str = user["UserName"]
            arn: str = user.get("Arn", f"arn:aws:iam::{account_id}:user/{name}")
            tags = self._get_user_tags(iam, user, name)
            has_active_key = self._has_active_key(iam, name)
            mfa_enabled = self._is_mfa_enabled(iam, name)
            password_enabled = self._has_console_password(iam, name, cr)
            has_admin = self._has_admin_policy(iam, name)
            has_service_wildcard = self._has_service_wildcard_policy(iam, name)
            has_older_90, has_unused_45 = self._check_access_keys_age_and_usage(iam, name)

            user_resources.append(
                Resource(
                    id=arn,
                    provider="aws",
                    type="iam_user",
                    name=name,
                    region="global",
                    config={
                        "has_active_access_key": has_active_key,
                        "mfa_enabled": mfa_enabled,
                        "password_enabled": password_enabled,
                        "has_admin_policy": has_admin,
                        "has_service_wildcard_policy": has_service_wildcard,
                        "has_keys_older_than_90_days": has_older_90,
                        "has_keys_unused_45_days": has_unused_45,
                    },
                    tags=tags,
                )
            )
        return user_resources

    def _statement_has_service_wildcard(self, doc: Any) -> bool:
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except json.JSONDecodeError:
                return False
        if not isinstance(doc, dict):
            return False
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            res = stmt.get("Resource", "")
            if res != "*" and res != ["*"]:
                continue
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            for action in actions:
                if isinstance(action, str) and action.endswith(":*") and action != "*:*":
                    return True
        return False

    def _policy_arn_has_service_wildcard(self, iam: Any, policy_arn: str) -> bool:
        try:
            pol_resp = iam.get_policy(PolicyArn=policy_arn)
            ver_id = pol_resp.get("Policy", {}).get("DefaultVersionId")
            if not ver_id:
                return False
            ver_resp = iam.get_policy_version(PolicyArn=policy_arn, VersionId=ver_id)
            doc = ver_resp.get("PolicyVersion", {}).get("Document", {})
            return self._statement_has_service_wildcard(doc)
        except ClientError as e:
            logger.warning("Failed to get policy %s: %s", policy_arn, e)
            return False

    def _has_service_wildcard_policy(self, iam: Any, name: str) -> bool:
        try:
            attached = iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", [])
            for pol in attached:
                pol_arn = pol.get("PolicyArn", "")
                if self._policy_arn_has_service_wildcard(iam, pol_arn):
                    return True
        except ClientError as e:
            logger.warning("Failed to list attached policies for user %s: %s", name, e)

        try:
            inline_names = iam.list_user_policies(UserName=name).get("PolicyNames", [])
            for inline_name in inline_names:
                p_resp = iam.get_user_policy(UserName=name, PolicyName=inline_name)
                doc = p_resp.get("PolicyDocument", {})
                if self._statement_has_service_wildcard(doc):
                    return True
        except (ClientError, json.JSONDecodeError) as e:
            logger.warning("Failed to get inline policy for user %s: %s", name, e)

        return False

    def _role_has_service_wildcard(self, iam: Any, role_name: str) -> bool:
        try:
            attached = iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
            for pol in attached:
                pol_arn = pol.get("PolicyArn", "")
                if self._policy_arn_has_service_wildcard(iam, pol_arn):
                    return True
        except ClientError as e:
            logger.warning("Failed to list attached policies for role %s: %s", role_name, e)

        try:
            inline_names = iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
            for inline_name in inline_names:
                p_resp = iam.get_role_policy(RoleName=role_name, PolicyName=inline_name)
                doc = p_resp.get("PolicyDocument", {})
                if self._statement_has_service_wildcard(doc):
                    return True
        except (ClientError, json.JSONDecodeError) as e:
            logger.warning("Failed to get inline policy for role %s: %s", role_name, e)

        return False

    def _get_user_tags(self, iam: Any, user: dict[str, Any], name: str) -> dict[str, str]:
        if "Tags" in user:
            return {t["Key"]: t["Value"] for t in user.get("Tags", [])}
        try:
            resp = iam.list_user_tags(UserName=name)
            return {t["Key"]: t["Value"] for t in resp.get("Tags", [])}
        except ClientError:
            return {}

    def _has_active_key(self, iam: Any, name: str) -> bool:
        try:
            resp = iam.list_access_keys(UserName=name)
            for key in resp.get("AccessKeyMetadata", []):
                if key.get("Status") == "Active":
                    return True
            return False
        except ClientError:
            return False

    def _is_mfa_enabled(self, iam: Any, name: str) -> bool:
        try:
            resp = iam.list_mfa_devices(UserName=name)
            return len(resp.get("MFADevices", [])) > 0
        except ClientError:
            return False

    def _has_admin_policy(self, iam: Any, name: str) -> bool:
        try:
            attached = iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", [])
            for pol in attached:
                pol_name = pol.get("PolicyName", "")
                pol_arn = pol.get("PolicyArn", "")
                if pol_name == "AdministratorAccess" or "AdministratorAccess" in pol_arn:
                    return True

            inline_names = iam.list_user_policies(UserName=name).get("PolicyNames", [])
            for inline_name in inline_names:
                p_resp = iam.get_user_policy(UserName=name, PolicyName=inline_name)
                doc = p_resp.get("PolicyDocument", {})
                if isinstance(doc, str):
                    doc = json.loads(doc)
                statements = doc.get("Statement", [])
                if isinstance(statements, dict):
                    statements = [statements]
                for stmt in statements:
                    if (
                        stmt.get("Effect") == "Allow"
                        and stmt.get("Action") in ("*", ["*"])
                        and stmt.get("Resource") in ("*", ["*"])
                    ):
                        return True
            return False
        except (ClientError, json.JSONDecodeError):
            return False

    def _check_access_keys_age_and_usage(self, iam: Any, name: str) -> tuple[bool, bool]:
        has_older_90 = False
        has_unused_45 = False
        try:
            resp = iam.list_access_keys(UserName=name)
            now = datetime.now(timezone.utc)
            for key in resp.get("AccessKeyMetadata", []):
                if key.get("Status") != "Active":
                    continue
                create_date = key.get("CreateDate")
                if create_date and (now - create_date).days > 90:
                    has_older_90 = True

                key_id = key.get("AccessKeyId")
                if key_id:
                    try:
                        lu_resp = iam.get_access_key_last_used(AccessKeyId=key_id)
                        lu_info = lu_resp.get("AccessKeyLastUsed", {})
                        last_used = lu_info.get("LastUsedDate")
                        if last_used:
                            if (now - last_used).days >= 45:
                                has_unused_45 = True
                        elif create_date and (now - create_date).days >= 45:
                            has_unused_45 = True
                    except ClientError:
                        pass
        except ClientError as e:
            logger.warning("Failed to check access key age and usage for user %s: %s", name, e)
        return has_older_90, has_unused_45

    def _collect_roles(self, iam: Any) -> list[Resource]:
        try:
            roles_resp = iam.list_roles()
        except ClientError as e:
            logger.warning("Failed to list IAM roles: %s", e)
            return []

        role_resources: list[Resource] = []
        for role in roles_resp.get("Roles", []):
            name: str = role["RoleName"]
            arn: str = role.get("Arn", f"arn:aws:iam:::role/{name}")
            trust_wildcard = self._role_trusts_wildcard(role)
            has_service_wildcard = self._role_has_service_wildcard(iam, name)
            has_admin = self._role_has_admin_policy(iam, name)
            attached_pols = self._get_role_attached_policies(iam, name)
            tags = {t["Key"]: t["Value"] for t in role.get("Tags", [])}

            role_resources.append(
                Resource(
                    id=arn,
                    provider="aws",
                    type="iam_role",
                    name=name,
                    region="global",
                    config={
                        "trust_wildcard_principal": trust_wildcard,
                        "has_service_wildcard_policy": has_service_wildcard,
                        "has_admin_policy": has_admin,
                        "attached_policies": attached_pols,
                    },
                    tags=tags,
                )
            )
        return role_resources

    def _role_has_admin_policy(self, iam: Any, role_name: str) -> bool:
        try:
            attached = iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
            for pol in attached:
                pol_name = pol.get("PolicyName", "")
                pol_arn = pol.get("PolicyArn", "")
                if pol_name == "AdministratorAccess" or "AdministratorAccess" in pol_arn:
                    return True

            inline_names = iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
            for inline_name in inline_names:
                p_resp = iam.get_role_policy(RoleName=role_name, PolicyName=inline_name)
                doc = p_resp.get("PolicyDocument", {})
                if isinstance(doc, str):
                    doc = json.loads(doc)
                statements = doc.get("Statement", [])
                if isinstance(statements, dict):
                    statements = [statements]
                for stmt in statements:
                    if (
                        stmt.get("Effect") == "Allow"
                        and stmt.get("Action") in ("*", ["*"])
                        and stmt.get("Resource") in ("*", ["*"])
                    ):
                        return True
            return False
        except (ClientError, json.JSONDecodeError):
            return False

    def _get_role_attached_policies(self, iam: Any, role_name: str) -> list[str]:
        try:
            attached = iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
            return [p.get("PolicyArn", p.get("PolicyName", "")) for p in attached]
        except ClientError:
            return []

    def _role_trusts_wildcard(self, role: dict[str, Any]) -> bool:
        doc = role.get("AssumeRolePolicyDocument", {})
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except json.JSONDecodeError:
                return False
        statements = doc.get("Statement", [])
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
