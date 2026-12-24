"""Add plain_title, what_is_wrong, why_it_matters, fix_steps to rule YAMLs."""
import pathlib
import yaml

RULES: dict[str, dict] = {
    "rules/aws/cloudtrail_log_validation_disabled.yaml": {
        "plain_title": "CloudTrail log file validation is turned off",
        "what_is_wrong": "Log file integrity validation is not enabled on this CloudTrail trail.",
        "why_it_matters": "Attackers could tamper with or delete audit logs without detection.",
        "fix_steps": ["Open the CloudTrail console and choose Trails.", "Select the trail and click Edit in the General details section.", "Under Additional settings, check Enable log file validation.", "Click Save changes."],
    },
    "rules/aws/cloudtrail_multi_region_disabled.yaml": {
        "plain_title": "CloudTrail only records activity in one region",
        "what_is_wrong": "This CloudTrail trail records events only in its home region, not all regions.",
        "why_it_matters": "Unauthorized activity in other AWS regions will go unrecorded and unnoticed.",
        "fix_steps": ["Open the CloudTrail console and select Trails.", "Choose the trail and click Edit in General details.", "Enable the toggle for Multi-region trail.", "Click Save changes."],
    },
    "rules/aws/iam_root_mfa_disabled.yaml": {
        "plain_title": "Root account is missing two-factor login",
        "what_is_wrong": "Multi-factor authentication is not configured for the root user account.",
        "why_it_matters": "A single compromised password allows complete and irreversible takeover of your entire AWS organization.",
        "fix_steps": ["Sign in to the AWS Console as the root user.", "Click your account name at top right and choose Security credentials.", "In the Multi-factor authentication section, click Assign MFA.", "Select an authenticator app, scan the QR code, and enter two consecutive codes."],
    },
    "rules/aws/iam_root_access_key.yaml": {
        "plain_title": "Root account has active access keys",
        "what_is_wrong": "The AWS root account has programmatic access keys configured.",
        "why_it_matters": "Root keys have unrestricted power and if leaked can lead to total account takeover.",
        "fix_steps": ["Sign in to the AWS Console as the root user.", "Click your account name at top right and choose Security credentials.", "Under Access keys, find the active key and click Actions > Deactivate.", "Confirm deactivation, then click Actions > Delete to remove the key permanently."],
    },
    "rules/aws/iam_user_mfa_disabled.yaml": {
        "plain_title": "Console user is missing two-factor login",
        "what_is_wrong": "An IAM user has console password access enabled without requiring multi-factor authentication.",
        "why_it_matters": "If an employee password is stolen or phished, attackers can log in directly to your AWS environment.",
        "fix_steps": ["Open the IAM console and choose Users.", "Click the user name and select the Security credentials tab.", "In the Multi-factor authentication section, click Assign MFA device.", "Choose an authenticator app or hardware token and complete the setup wizard."],
    },
    "rules/aws/iam_user_admin_policy.yaml": {
        "plain_title": "IAM user has full administrator permissions",
        "what_is_wrong": "This IAM user has full administrator permissions assigned directly.",
        "why_it_matters": "Overprivileged users increase the blast radius if their credentials are compromised.",
        "fix_steps": ["Open the IAM console and select Users.", "Select the user and open the Permissions tab.", "Locate AdministratorAccess policy or inline policy granting full rights.", "Click Remove policy and attach only specific least-privilege job policies."],
    },
    "rules/aws/iam_policy_service_wildcard.yaml": {
        "plain_title": "IAM policy grants wildcard service permissions",
        "what_is_wrong": "An attached policy allows full wildcard actions on all resources across a service.",
        "why_it_matters": "Broad wildcard access allows unintended data access and privilege escalation.",
        "fix_steps": ["Open the IAM console and click Policies.", "Select the policy and choose Edit.", "Replace wildcard actions like s3:* or ec2:* with specific required actions.", "Narrow Resource: '*' to specific resource ARNs and save changes."],
    },
    "rules/aws/iam_role_wildcard_principal.yaml": {
        "plain_title": "IAM role trust policy allows anyone access",
        "what_is_wrong": "The role trust policy specifies a wildcard principal allowing anyone to assume the role.",
        "why_it_matters": "External unauthorized AWS accounts can assume this role and access your internal systems.",
        "fix_steps": ["Open the IAM console and choose Roles.", "Select the role and open the Trust relationships tab.", "Click Edit trust policy.", "Replace Principal: '*' with specific AWS account IDs or service principals and save."],
    },
    "rules/aws/rds_publicly_accessible.yaml": {
        "plain_title": "Database is directly exposed to the internet",
        "what_is_wrong": "The RDS database instance has a public IP address accessible from the internet.",
        "why_it_matters": "Exposed databases are constantly targeted by automated brute force and vulnerability scan attacks.",
        "fix_steps": ["Open the Amazon RDS console and choose Databases.", "Select the database instance and click Modify.", "In the Connectivity section, set Public access to Not publicly accessible.", "Click Continue and select Apply immediately."],
    },
    "rules/aws/rds_storage_unencrypted.yaml": {
        "plain_title": "Database storage is not encrypted at rest",
        "what_is_wrong": "The database volume does not have server-side encryption enabled.",
        "why_it_matters": "Unencrypted data at rest fails compliance standards and risks exposure if storage media is stolen.",
        "fix_steps": ["Take a snapshot of the current database from the RDS console.", "Select the snapshot and copy it with encryption enabled using an AWS KMS key.", "Restore from the encrypted snapshot as a new database instance.", "Update application connection strings and decommission the old instance."],
    },
    "rules/aws/s3_bucket_public_access_block.yaml": {
        "plain_title": "S3 bucket public access block is disabled",
        "what_is_wrong": "The S3 bucket does not have Block Public Access settings fully enabled.",
        "why_it_matters": "Misconfigured bucket policies or ACLs could accidentally expose private files to anyone on the internet.",
        "fix_steps": ["Open the Amazon S3 console and click your bucket name.", "Go to the Permissions tab.", "In Block public access (bucket settings), click Edit.", "Check Block all public access, click Save changes, and type confirm."],
    },
    "rules/aws/s3_bucket_public_policy.yaml": {
        "plain_title": "S3 bucket policy allows public data access",
        "what_is_wrong": "The bucket policy explicitly grants permissions to anonymous or wildcard principals.",
        "why_it_matters": "Confidential company files and backups stored in this bucket can be downloaded by anyone.",
        "fix_steps": ["Open the Amazon S3 console and choose your bucket.", "Select the Permissions tab and scroll to Bucket policy.", "Click Edit and remove all statements containing Principal: '*'.", "Save the policy and verify no anonymous access remains."],
    },
    "rules/aws/s3_bucket_public_read_acl.yaml": {
        "plain_title": "S3 bucket grants public read access via ACL",
        "what_is_wrong": "The bucket Access Control List grants read permissions to everyone or all authenticated users.",
        "why_it_matters": "Anyone on the internet can browse and download files stored in this bucket.",
        "fix_steps": ["Open the Amazon S3 console and click your bucket.", "Go to the Permissions tab and scroll to Access control list.", "Click Edit and remove Read and List permissions for Everyone (public access).", "Check the confirmation box and click Save changes."],
    },
    "rules/aws/s3_encryption_disabled.yaml": {
        "plain_title": "S3 bucket default encryption is turned off",
        "what_is_wrong": "Default server-side encryption is not enabled on this S3 bucket.",
        "why_it_matters": "Unencrypted files violate compliance frameworks and increase exposure risk if data is stolen.",
        "fix_steps": ["Open the Amazon S3 console and select your bucket.", "Choose the Properties tab.", "Scroll to Default encryption and click Edit.", "Select Server-side encryption with Amazon S3 managed keys (SSE-S3) and click Save changes."],
    },
    "rules/aws/sg_all_ports_open_to_world.yaml": {
        "plain_title": "Security group leaves every port wide open",
        "what_is_wrong": "A security group rule allows unrestricted inbound traffic across all ports from the entire internet.",
        "why_it_matters": "All services and listening ports on attached servers are directly exposed to attackers.",
        "fix_steps": ["Open the Amazon EC2 console and choose Security Groups.", "Select the security group and open the Inbound rules tab.", "Click Edit inbound rules and find the All traffic rule with 0.0.0.0/0 source.", "Click Delete on that rule and click Save rules."],
    },
    "rules/aws/sg_db_open_to_world.yaml": {
        "plain_title": "Security group exposes database port to internet",
        "what_is_wrong": "A database port such as MySQL or PostgreSQL is open to the entire internet.",
        "why_it_matters": "Attackers can attempt password guessing and exploit database vulnerabilities to steal data.",
        "fix_steps": ["Open the Amazon EC2 console and select Security Groups.", "Select the security group and open the Inbound rules tab.", "Click Edit inbound rules and locate the database port rule.", "Change the source from 0.0.0.0/0 to your application security group ID and click Save rules."],
    },
    "rules/aws/sg_rdp_open_to_world.yaml": {
        "plain_title": "Windows Remote Desktop port open to internet",
        "what_is_wrong": "Inbound RDP port 3389 is open to 0.0.0.0/0 without any network restriction.",
        "why_it_matters": "Publicly accessible RDP is a primary entry point for ransomware attacks and brute force intrusions.",
        "fix_steps": ["Open the Amazon EC2 console and select Security Groups.", "Choose the security group and click the Inbound rules tab.", "Click Edit inbound rules and locate the port 3389 rule.", "Change the source to your office IP or corporate VPN CIDR and click Save rules."],
    },
    "rules/aws/sg_ssh_open_to_world.yaml": {
        "plain_title": "SSH remote server access open to internet",
        "what_is_wrong": "Inbound SSH port 22 is open to the entire internet.",
        "why_it_matters": "Exposed SSH ports are subjected to continuous automated password and key guessing attacks.",
        "fix_steps": ["Open the Amazon EC2 console and select Security Groups.", "Choose the security group and click the Inbound rules tab.", "Click Edit inbound rules and locate the port 22 rule.", "Update the source to your specific IP or use AWS Systems Manager Session Manager instead."],
    },
    "rules/azure/nsg_all_ports_open_to_world.yaml": {
        "plain_title": "Network security group allows all internet traffic",
        "what_is_wrong": "A network security group rule allows unrestricted inbound access on all ports from the internet.",
        "why_it_matters": "All servers attached to this security group are directly exposed to internet attacks.",
        "fix_steps": ["Open the Azure portal and go to Network security groups.", "Select the security group and open Inbound security rules.", "Click on the rule allowing all ports from Any or Internet.", "Click Delete and confirm removal."],
    },
    "rules/azure/nsg_rdp_open_to_world.yaml": {
        "plain_title": "Remote Desktop port exposed to the internet",
        "what_is_wrong": "Inbound RDP port 3389 is reachable from the internet without restrictions.",
        "why_it_matters": "Exposed RDP allows attackers to attempt remote server compromise and ransomware deployment.",
        "fix_steps": ["Open the Azure portal and navigate to Network security groups.", "Select your security group and choose Inbound security rules.", "Select the rule for port 3389.", "Change the source to your corporate IP range or use Azure Bastion instead."],
    },
    "rules/azure/nsg_ssh_open_to_world.yaml": {
        "plain_title": "SSH remote server access open to internet",
        "what_is_wrong": "Inbound SSH port 22 is reachable from the internet.",
        "why_it_matters": "Exposed SSH ports are targeted by continuous automated brute force attacks.",
        "fix_steps": ["Open the Azure portal and navigate to Network security groups.", "Select your security group and choose Inbound security rules.", "Select the rule for port 22.", "Restrict the source to authorized IP addresses or use Azure Bastion."],
    },
    "rules/azure/role_assignment_subscription_owner.yaml": {
        "plain_title": "User has full subscription owner permissions",
        "what_is_wrong": "An individual account holds the Owner role at subscription scope.",
        "why_it_matters": "Compromise of this account gives attackers complete control of all subscription resources.",
        "fix_steps": ["Open the Azure portal and navigate to Subscriptions.", "Select the subscription and choose Access control (IAM).", "Click Role assignments and locate the user with Owner role.", "Remove the assignment and grant least-privilege resource-level roles instead."],
    },
    "rules/azure/storage_minimum_tls_version.yaml": {
        "plain_title": "Storage account allows outdated TLS protocols",
        "what_is_wrong": "The storage account accepts connections using TLS 1.0 or 1.1.",
        "why_it_matters": "Legacy TLS protocols have known weaknesses enabling network eavesdropping on data in transit.",
        "fix_steps": ["Open the Azure portal and navigate to Storage accounts.", "Select your storage account and click Configuration under Settings.", "Set Minimum TLS version to TLS 1.2.", "Click Save at the top."],
    },
    "rules/azure/storage_public_access_allowed.yaml": {
        "plain_title": "Storage account allows public blob access",
        "what_is_wrong": "Public blob access is permitted on this storage account.",
        "why_it_matters": "Anyone on the internet could access private files stored in public containers.",
        "fix_steps": ["Open the Azure portal and navigate to Storage accounts.", "Choose the storage account and click Configuration.", "Set Allow Blob anonymous access to Disabled.", "Click Save."],
    },
    "rules/azure/storage_secure_transfer_disabled.yaml": {
        "plain_title": "Storage account allows unencrypted HTTP connections",
        "what_is_wrong": "Secure transfer (HTTPS) is not required for requests to this storage account.",
        "why_it_matters": "Data in transit can be intercepted by attackers via unencrypted HTTP connections.",
        "fix_steps": ["Open the Azure portal and select Storage accounts.", "Select your storage account and go to Configuration.", "Enable Secure transfer required.", "Click Save."],
    },
    "rules/azure/storage_soft_delete_disabled.yaml": {
        "plain_title": "Storage account soft delete is disabled",
        "what_is_wrong": "Soft delete protection is not enabled for blobs in this storage account.",
        "why_it_matters": "Accidentally or maliciously deleted files cannot be recovered without this safeguard.",
        "fix_steps": ["Open the Azure portal and select Storage accounts.", "Select the storage account and open Data protection.", "Enable soft delete for blobs with a retention period of at least 7 days.", "Click Save."],
    },
}

ROOT = pathlib.Path(__file__).resolve().parent.parent
for rel_path, fields in RULES.items():
    p = ROOT / rel_path
    if not p.exists():
        print(f"SKIP (not found): {rel_path}")
        continue
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    data.update(fields)
    p.write_text(yaml.dump(data, sort_keys=False, width=1000, allow_unicode=True), encoding="utf-8")
    print(f"Updated {rel_path}")

print("Done.")
