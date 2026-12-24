from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, field_validator


class Resource(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="allow")

    id: str
    provider: str
    type: str
    name: str
    region: str
    config: dict[str, Any] = Field(default_factory=dict)
    tags: dict[str, str] = Field(default_factory=dict)

    def __getitem__(self, item: str) -> Any:
        return getattr(self, item)


class Finding(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="allow")

    rule_id: str
    resource_id: str
    severity: str
    cis_id: str
    title: str
    remediation: str
    status: str
    risk_score: float = 0.0
    provider: str = "aws"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    resource_type: str = ""
    resource_name: str = ""
    region: str = ""
    plain_title: str = ""
    what_is_wrong: str = ""
    why_it_matters: str = ""
    fix_steps: list[str] | str = ""

    @field_validator("timestamp", mode="after")
    @classmethod
    def ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v

    def __getitem__(self, item: str) -> Any:
        return getattr(self, item)


class Scan(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="allow")

    id: str
    timestamp: datetime
    score: float
    account_id: str | None = None
    passed_checks: int = 0
    total_checks: int = 0

    @field_validator("timestamp", mode="after")
    @classmethod
    def ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v

    def __getitem__(self, item: str) -> Any:
        return getattr(self, item)
