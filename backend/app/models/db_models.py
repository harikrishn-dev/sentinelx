from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source_type: Mapped[str] = mapped_column(String(32), index=True)
    event_category: Mapped[str] = mapped_column(String(32), index=True)
    event_action: Mapped[str] = mapped_column(String(64), index=True)
    outcome: Mapped[str] = mapped_column(String(24), default="unknown")
    severity: Mapped[str] = mapped_column(String(16), default="info")
    host_name: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    user_name: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(256), index=True, nullable=True)
    process_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    parent_process_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    command_line: Mapped[str | None] = mapped_column(Text, nullable=True)
    domain: Mapped[str | None] = mapped_column(String(256), index=True, nullable=True)
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    file_hash: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    file_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    bytes_sent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    bytes_received: Mapped[int | None] = mapped_column(Integer, nullable=True)
    event_code: Mapped[str | None] = mapped_column(String(32), nullable=True)
    scenario_tag: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True)
    ground_truth_label: Mapped[str | None] = mapped_column(String(32), nullable=True)
    raw_event: Mapped[dict] = mapped_column(JSON, default=dict)
    enrichment_matches: Mapped[list] = mapped_column(JSON, default=list)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DetectionAlert(Base):
    __tablename__ = "detection_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_title: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.8)
    status: Mapped[str] = mapped_column(String(24), default="New", index=True)
    description: Mapped[str] = mapped_column(Text)
    explanation: Mapped[str] = mapped_column(Text)
    detection_type: Mapped[str] = mapped_column(String(32), default="rule")
    mitre_tactics: Mapped[list] = mapped_column(JSON, default=list)
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    matched_event_ids: Mapped[list] = mapped_column(JSON, default=list)
    entities: Mapped[dict] = mapped_column(JSON, default=dict)
    false_positive_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    case_id: Mapped[int | None] = mapped_column(ForeignKey("investigation_cases.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    case: Mapped["InvestigationCase | None"] = relationship("InvestigationCase", back_populates="alerts")


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator_type: Mapped[str] = mapped_column(String(24), index=True)
    value: Mapped[str] = mapped_column(String(512), index=True)
    threat_type: Mapped[str] = mapped_column(String(64), default="suspicious")
    source_name: Mapped[str] = mapped_column(String(128))
    source_reference: Mapped[str | None] = mapped_column(String(256), nullable=True)
    confidence: Mapped[int] = mapped_column(Integer, default=65)
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    description: Mapped[str] = mapped_column(Text, default="")
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    stix_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_updated: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)


class InvestigationCase(Base):
    __tablename__ = "investigation_cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_number: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(256))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default="high", index=True)
    status: Mapped[str] = mapped_column(String(24), default="New", index=True)
    assignee: Mapped[str] = mapped_column(String(128), default="Unassigned")
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    related_entities: Mapped[dict] = mapped_column(JSON, default=dict)
    recommended_actions: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    alerts: Mapped[list[DetectionAlert]] = relationship("DetectionAlert", back_populates="case")
    notes: Mapped[list["CaseNote"]] = relationship("CaseNote", back_populates="case", cascade="all, delete-orphan")


class CaseNote(Base):
    __tablename__ = "case_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("investigation_cases.id"), index=True)
    author: Mapped[str] = mapped_column(String(128), default="SOC Analyst")
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    case: Mapped[InvestigationCase] = relationship("InvestigationCase", back_populates="notes")


class MLAnomalyRecord(Base):
    __tablename__ = "ml_anomaly_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    entity_type: Mapped[str] = mapped_column(String(32), index=True)
    entity_key: Mapped[str] = mapped_column(String(256), index=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    isolation_forest_score: Mapped[float] = mapped_column(Float)
    robust_z_score: Mapped[float] = mapped_column(Float)
    combined_anomaly_score: Mapped[float] = mapped_column(Float, index=True)
    is_anomalous: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    features: Mapped[dict] = mapped_column(JSON, default=dict)
    feature_contributions: Mapped[list] = mapped_column(JSON, default=list)
    related_event_ids: Mapped[list] = mapped_column(JSON, default=list)
    matched_by_rules: Mapped[bool] = mapped_column(Boolean, default=False)
    ground_truth_anomalous: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IngestionRun(Base):
    __tablename__ = "ingestion_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_name: Mapped[str] = mapped_column(String(128))
    source_type: Mapped[str] = mapped_column(String(32))
    events_parsed: Mapped[int] = mapped_column(Integer, default=0)
    events_inserted: Mapped[int] = mapped_column(Integer, default=0)
    events_deduplicated: Mapped[int] = mapped_column(Integer, default=0)
    events_malformed: Mapped[int] = mapped_column(Integer, default=0)
    alerts_generated: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
