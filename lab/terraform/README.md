# CSPM Lab: Infrastructure Security Posture Demo

This directory contains Terraform configurations designed to demonstrate security scanning, posture scoring, remediation, and rescan drift tracking against AWS CIS benchmarks.

- `insecure/`: Baseline deployment containing 40 deliberate misconfigurations across S3, IAM, EC2 Security Groups, RDS, and CloudTrail.
- `fixed/`: Remediated deployment resolving 29 misconfigurations and retaining 11 documented accepted risks.

---

## Posture Score Breakdown

Scoring formula:
$$\text{Score} = \frac{\text{Passed Checks}}{\text{Total Checks}} \times 100$$

| Resource Type | Resource Count | Evaluated Rules / Resource | Total Checks | Insecure Fails | Fixed Fails |
|---|---|---|---|---|---|
| **S3 Buckets** | 8 | 4 | 32 | 12 | 3 |
| **IAM Users** | 5 | 3 | 15 | 6 | 2 |
| **IAM Roles** | 5 | 1 | 5 | 3 | 1 |
| **Security Groups** | 8 | 4 | 32 | 12 | 3 |
| **RDS Instances** | 5 | 2 | 10 | 4 | 1 |
| **CloudTrail Trails** | 3 | 2 | 6 | 3 | 1 |
| **Totals** | **34** | — | **104** | **40** (Score: **61.54%** $\approx$ **62%**) | **11** (Score: **89.42%** $\approx$ **89%**) |

---

## Demo Steps

> **IMPORTANT**: In accordance with project security policies (`AGENTS.md`), do not deploy real cloud resources during automated evaluation or testing without explicit user authorization. Use fixture mode or read-only assessment.

### Step 1: Deploy Insecure Baseline

Initialize and apply the deliberate misconfigurations in your designated sandbox account:

```bash
cd lab/terraform/insecure
terraform init
terraform plan -out=tfplan
terraform apply tfplan
```

### Step 2: Execute Initial CSPM Scan

Run the CSPM engine against the AWS environment (or test using the collector in read-only mode):

```bash
python -c "
from cspm.collectors.aws import AWSCollector
from cspm.engine import RuleEngine
from pathlib import Path

engine = RuleEngine.from_directory(Path('rules/aws'))
resources = AWSCollector(region_name='us-east-1').collect()
scan, findings = engine.scan(resources)

print(f'Scan ID: {scan.id}')
print(f'Resources: {len(resources)}')
print(f'Findings: {len(findings)} violations')
print(f'Posture Score: {scan.score:.2f}% (Expected ~62%)')
"
```

Expected result:
- **Findings**: 40 misconfigurations detected
- **Posture Score**: **61.54%** (about **62%**)

### Step 3: Apply Security Remediations

Deploy the remediated infrastructure:

```bash
cd ../fixed
terraform init
terraform plan -out=tfplan
terraform apply tfplan
```

Key fixes applied:
- **S3**: Added S3 Public Access Blocks, enabled default AES-256 SSE encryption, restricted public read ACLs, and converted bucket policies to HTTPS-only deny blocks.
- **IAM**: Replaced `AdministratorAccess` with least-privilege policies, attached MFA enforcement policies, and eliminated wildcard trust principals on IAM roles.
- **EC2 / Security Groups**: Restricted unrestricted ingress on SSH (22), RDP (3389), database ports (3306, 5432, 27017), and full-port openings (`0.0.0.0/0`) to authorized CIDR blocks / VPN ranges.
- **RDS**: Disabled public accessibility and enabled KMS/storage encryption.
- **CloudTrail**: Enabled multi-region trail logging and enabled log file integrity validation.

### Step 4: Rescan and Verify Posture Improvement

Rescan the updated environment and evaluate drift:

```bash
python -c "
from cspm.collectors.aws import AWSCollector
from cspm.engine import RuleEngine
from cspm.scoring import rescan
from pathlib import Path

engine = RuleEngine.from_directory(Path('rules/aws'))
resources = AWSCollector(region_name='us-east-1').collect()
scan, current_findings = engine.scan(resources)

print(f'Rescan Score: {scan.score:.2f}% (Expected ~89%)')
print(f'Remaining Active Findings: {len(current_findings)}')
"
```

Expected result:
- **Remaining Active Findings**: 11 accepted risk items
- **Fixed Findings**: 29 remediated violations
- **Posture Score**: **89.42%** (about **89%**)

### Step 5: Tear Down (Clean Up)

Once the demo is complete, destroy all resources to avoid unnecessary cloud costs:

```bash
cd lab/terraform/fixed
terraform destroy -auto-approve
```
