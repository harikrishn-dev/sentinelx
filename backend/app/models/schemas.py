from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field


class NormalizedEvent(BaseModel):
    """SentinelX Common Event Model (CEM) v1.0."""

    event_uid: str
    timestamp: datetime
    source_type: str
    event_category: str
    event_action: str
    outcome: str = "unknown"
    severity: str = "info"
    host_name: str | None = None
    user_name: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None
    process_name: str | None = None
    process_id: int | None = None
    parent_process_name: str | None = None
    command_line: str | None = None
    domain: str | None = None
    url: str | None = None
    file_hash: str | None = None
    file_path: str | None = None
    bytes_sent: int | None = None
    bytes_received: int | None = None
    event_code: str | None = None
    scenario_tag: str | None = None
    is_simulated: bool = True
    ground_truth_label: str | None = None
    raw_event: dict[str, Any] = Field(default_factory=dict)


class IngestRequest(BaseModel):
    source_type: str = Field(..., description="sysmon | linux_auth | suricata | zeek | auto")
    payload: str | list[dict[str, Any]]
    source_name: str = "manual_upload"
    scenario_tag: str | None = None
    is_simulated: bool = True
    run_detection: bool = True


class CaseCreateRequest(BaseModel):
    title: str
    description: str = ""
    severity: str = "high"
    assignee: str = "SOC Tier-2 Analyst"
    alert_ids: list[int] = Field(default_factory=list)


class CaseUpdateRequest(BaseModel):
    status: str | None = None
    severity: str | None = None
    assignee: str | None = None
    title: str | None = None
    description: str | None = None


class CaseNoteCreateRequest(BaseModel):
    author: str = "SOC Tier-2 Analyst"
    content: str


class AlertStatusUpdateRequest(BaseModel):
    status: str


class IndicatorCreateRequest(BaseModel):
    indicator_type: str
    value: str
    threat_type: str = "suspicious"
    source_name: str = "Local Analyst Feed"
    source_reference: str | None = None
    confidence: int = Field(default=70, ge=0, le=100)
    severity: str = "medium"
    description: str = ""
    mitre_techniques: list[str] = Field(default_factory=list)


class StixImportRequest(BaseModel):
    bundle: dict[str, Any]
    source_name: str = "STIX 2.1 Bundle Import"


class RuleTestRequest(BaseModel):
    rule_yaml: str
    sample_events: list[dict[str, Any]]
