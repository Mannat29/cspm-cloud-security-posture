from datetime import datetime
from typing import Any
from pydantic import BaseModel, ConfigDict, Field

from cspm.graph.attack_paths import AttackPath, AttackPathReport
from cspm.models import Finding


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    mode: str = "demo"
    fixture_path: str | None = None
    provider: str = "aws"
    region: str = "us-east-1"
    stage: int | None = None


class ConnectRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    access_key_id: str
    secret_access_key: str
    session_token: str | None = None
    region: str = "us-east-1"


class ConnectResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="allow")

    session_id: str
    account_id_masked: str
    region: str


class DisconnectRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    delete_data: bool = False


class DisconnectResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="allow")

    status: str = "disconnected"
    deleted_data: bool = False


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="allow")

    id: str
    scan_id: str
    timestamp: datetime
    score: float
    passed_checks: int = 0
    total_checks: int = 0
    findings_count: int
    findings: list[Finding] = Field(default_factory=list)
    stage: int = 0
    provider: str = "aws"
    source: str = "demo"


class ScoreTrendItem(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="allow")

    id: str
    scan_id: str
    timestamp: datetime
    score: float


class AttackPathsRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    mode: str = "demo"
    fixture_path: str | None = None
    provider: str = "aws"
    region: str = "us-east-1"


class RescanRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    previous_scan_id: str | None = None
    fixture_path: str | None = None
    provider: str = "aws"


class RescanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="allow")

    id: str
    scan_id: str
    score: float
    fixed_count: int
    still_open_count: int
    new_count: int
    fixed: list[Finding] = Field(default_factory=list)
    still_open: list[Finding] = Field(default_factory=list)
    new: list[Finding] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)


class SettingsPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    auto_scan_interval: str | None = None
    slack_webhook: str | None = None
    telegram_webhook: str | None = None


class SettingsResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    auto_scan_interval: str = "off"
    slack_webhook: str = ""
    telegram_webhook: str = ""
    last_scanned: str | None = None


class CISControlItem(BaseModel):
    model_config = ConfigDict(extra="allow")

    cis_id: str
    title: str
    category: str = ""
    severity: str = "MEDIUM"
    status: str
    failing_resources: list[str] = Field(default_factory=list)
    remediation: str = ""


class CISComplianceResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    compliance_rate: float
    total_controls: int
    passed_controls: int
    failed_controls: int
    controls: list[CISControlItem] = Field(default_factory=list)

