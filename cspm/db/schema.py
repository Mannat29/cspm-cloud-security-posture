from datetime import datetime, timezone
from typing import Any
from sqlalchemy import DateTime, Float, ForeignKey, Integer, JSON, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class ScanTable(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    account_id: Mapped[str] = mapped_column(String, default="", nullable=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    score: Mapped[float] = mapped_column(Float, nullable=False)
    passed_checks: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    total_checks: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    provider: Mapped[str] = mapped_column(String, default="aws", nullable=True)
    source: Mapped[str] = mapped_column(String, default="demo", nullable=True)
    stage: Mapped[int] = mapped_column(Integer, default=0, nullable=True)

    findings: Mapped[list["FindingTable"]] = relationship(
        "FindingTable",
        back_populates="scan",
        cascade="all, delete-orphan",
    )
    resources: Mapped[list["ResourceTable"]] = relationship(
        "ResourceTable",
        back_populates="scan",
        cascade="all, delete-orphan",
    )


class ResourceTable(Base):
    __tablename__ = "resources"

    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(
        String,
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    provider: Mapped[str] = mapped_column(String, nullable=False)
    type: Mapped[str] = mapped_column(String, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    region: Mapped[str] = mapped_column(String, nullable=False)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    tags: Mapped[dict[str, str]] = mapped_column(JSON, default=dict, nullable=False)

    scan: Mapped["ScanTable"] = relationship("ScanTable", back_populates="resources")


class FindingTable(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String,
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    rule_id: Mapped[str] = mapped_column(String, nullable=False)
    resource_id: Mapped[str] = mapped_column(String, nullable=False)
    severity: Mapped[str] = mapped_column(String, nullable=False)
    cis_id: Mapped[str] = mapped_column(String, nullable=False)
    title: Mapped[str] = mapped_column(String, nullable=False)
    remediation: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    category: Mapped[str] = mapped_column(String, default="", nullable=False)
    provider: Mapped[str] = mapped_column(String, default="aws", nullable=False)
    aws_cli_fix: Mapped[str] = mapped_column(String, default="", nullable=False)
    azure_cli_fix: Mapped[str] = mapped_column(String, default="", nullable=False)
    terraform_fix: Mapped[str] = mapped_column(String, default="", nullable=False)
    resource_type: Mapped[str] = mapped_column(String, default="", nullable=True)
    resource_name: Mapped[str] = mapped_column(String, default="", nullable=True)
    region: Mapped[str] = mapped_column(String, default="", nullable=True)
    plain_title: Mapped[str] = mapped_column(String, default="", nullable=True)
    what_is_wrong: Mapped[str] = mapped_column(String, default="", nullable=True)
    why_it_matters: Mapped[str] = mapped_column(String, default="", nullable=True)
    fix_steps: Mapped[Any] = mapped_column(JSON, default=list, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    scan: Mapped["ScanTable"] = relationship("ScanTable", back_populates="findings")
