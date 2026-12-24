# Cloud Security Posture Management (CSPM)

Lightweight multi-cloud security posture management tool for AWS and Azure. Scans configurations, evaluates declarative security rules mapped to CIS benchmarks, scores posture, models attack paths, tracks drift, and surfaces findings via FastAPI and Streamlit.

---

## Architecture

```mermaid
flowchart TD
    subgraph Inputs ["Inputs & Telemetry"]
        CloudAWS["AWS APIs (boto3)"]
        CloudAzure["Azure APIs (azure-sdk)"]
        Fixtures["JSON Fixtures (Offline Mode)"]
    end

    subgraph Collection ["Collection & Normalization"]
        AWSCol["AWS Collector"]
        AzureCol["Azure Collector"]
        Norm["Resource Normalizer"]
    end

    subgraph Engine ["Rule & Assessment Engine"]
        RulesYAML["YAML Security Rules (CIS Benchmarks)"]
        RuleEng["Rule Engine & Safe Evaluator"]
        AttackGraph["Attack Path Engine (NetworkX)"]
        Scorer["Posture & Risk Scorer"]
        Drift["Drift & Rescan Tracker"]
    end

    subgraph Persistence ["Persistence & Alerts"]
        DB[("SQLite / SQLAlchemy")]
        AlertSvc["Alert Service (Webhooks / Slack)"]
    end

    subgraph Interfaces ["Interfaces & Consumers"]
        API["FastAPI REST Backend"]
        Dashboard["Streamlit UI Dashboard"]
        Reports["Compliance Reports (HTML / PDF)"]
        Bench["Prowler Benchmark Script"]
    end

    CloudAWS --> AWSCol
    CloudAzure --> AzureCol
    Fixtures --> AWSCol
    Fixtures --> AzureCol

    AWSCol --> Norm
    AzureCol --> Norm
    Norm --> RuleEng

    RulesYAML --> RuleEng
    RuleEng --> Scorer
    RuleEng --> AttackGraph
    Scorer --> Drift

    Scorer --> DB
    AttackGraph --> DB
    Drift --> DB
    RuleEng --> AlertSvc

    DB --> API
    API --> Dashboard
    API --> Reports
    RuleEng --> Bench
```

---

## Setup Steps

### 1. Prerequisites
- Python 3.11+
- Git

### 2. Virtual Environment & Dependencies
```bash
python -m venv .venv

# On Linux/macOS:
source .venv/bin/activate

# On Windows:
.venv\Scripts\Activate.ps1

pip install boto3 azure-identity azure-mgmt-resource azure-mgmt-storage azure-mgmt-network azure-mgmt-authorization fastapi uvicorn sqlalchemy streamlit networkx plotly pytest pyyaml pydantic requests
```

### 3. Environment Configuration
For offline fixture assessment (default):
```bash
# Windows PowerShell
$env:CSPM_FIXTURE_MODE = "true"
$env:CSPM_FIXTURE_PATH = "fixtures/aws_insecure.json"

# Linux / macOS
export CSPM_FIXTURE_MODE="true"
export CSPM_FIXTURE_PATH="fixtures/aws_insecure.json"
```

For live AWS/Azure scans (requires read-only credentials):
```bash
# AWS
export AWS_REGION="us-east-1"
export AWS_ACCESS_KEY_ID="<READ_ONLY_KEY>"
export AWS_SECRET_ACCESS_KEY="<READ_ONLY_SECRET>"

# Azure
export AZURE_SUBSCRIPTION_ID="<SUBSCRIPTION_ID>"
export AZURE_TENANT_ID="<TENANT_ID>"
export AZURE_CLIENT_ID="<READ_ONLY_CLIENT_ID>"
export AZURE_CLIENT_SECRET="<READ_ONLY_SECRET>"
```

### 4. Run Test Suite
```bash
pytest
```

---

## Demo Script

Execute an end-to-end demo using built-in fixtures:

```bash
# 1. Run automated scan and posture score via Python CLI
python -c "
from cspm.collectors.aws import AWSCollector
from cspm.engine import RuleEngine
collector = AWSCollector('fixtures/aws_insecure.json')
resources = collector.collect()
engine = RuleEngine.from_directory('rules/aws')
scan, findings = engine.scan(resources)
print(f'Scan ID: {scan.id} | Score: {scan.score:.1f}% | Total Violations: {len(findings)}')
"

# 2. Run benchmark comparison against Prowler JSON output
python scripts/benchmark_prowler.py --prowler fixtures/prowler_sample.json

# 3. Start the FastAPI backend
uvicorn cspm.api.app:app --host 0.0.0.0 --port 8000 &

# 4. Launch the Streamlit dashboard
streamlit run dashboard/app.py

# 5. Trigger a scan via REST API
curl -X POST http://127.0.0.1:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"provider": "aws", "fixture_path": "fixtures/aws_insecure.json"}'

# 6. Verify drift tracking between baseline and remediated state
curl -X POST http://127.0.0.1:8000/rescan \
  -H "Content-Type: application/json" \
  -d '{"provider": "aws", "fixture_path": "fixtures/aws_secure.json"}'
```

---

## Posture Scoring Methodology

The posture score measures the severity-weighted share of security checks passed across all evaluated resources:

$$\text{Posture Score} = \frac{\sum_{i \in \text{passed}} w_i}{\sum_{i \in \text{applicable}} w_i} \times 100$$

### Severity Weights
- **CRITICAL**: 10
- **HIGH**: 6
- **MEDIUM**: 3
- **LOW**: 1

### Scoring Return Values
Every scan evaluation returns:
- `passed_checks`: Count of rules passed across all evaluated resources.
- `total_checks`: Total count of applicable rule-resource evaluations.
- `score`: Severity-weighted percentage of passed checks (0.0% – 100.0%).

Severe misconfigurations heavily penalize the score; for instance, 2 Critical plus 4 High severity violations ($10 \times 2 + 6 \times 4 = 44$ penalty weight) ensure the overall posture score remains clearly below 70%.

---

## Security Design

1. **Read-Only Roles (Least Privilege)**:
   - Evaluator operates under strict read-only access.
   - AWS: Assumes an IAM role restricted to `SecurityAudit` and `ViewOnlyAccess` managed policies. All mutating actions (`Put*`, `Delete*`, `Create*`, `Update*`) are explicitly denied.
   - Azure: Scoped strictly to the built-in `Reader` role at the subscription or management group scope.
   - Offline Fixture Mode ensures complete isolation from live clouds during testing and CI/CD pipelines.

2. **Encrypted Credentials & Secret Management**:
   - Zero hardcoded credentials in codebase, configs, or rules.
   - Authentication relies on short-lived STS tokens (AWS IAM Roles Anywhere / Instance Profiles) and Azure Managed Identities.
   - Static credentials, when required, must be supplied via encrypted environment variables or secrets managers (AWS Secrets Manager / Azure Key Vault).

3. **Audit Log & Tamper-Evident History**:
   - Scans record UTC timestamps, scan identifiers, collected resource IDs, and rule evaluations into SQLite using SQLAlchemy.
   - Drift detection monitors security regression between consecutive scans (`fixed`, `still_open`, `new` findings).
   - Read-only queries protect scan history from alteration.
