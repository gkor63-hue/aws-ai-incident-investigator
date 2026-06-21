# src/models/schemas.py
# ─────────────────────────────────────────────────────────
# Pydantic models for all request/response shapes used by
# the AWS AI Incident Investigator.
# ─────────────────────────────────────────────────────────

from __future__ import annotations
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings
from typing import Optional, Literal
from enum import Enum


# ── Settings ─────────────────────────────────────────────

class Settings(BaseSettings):
    """
    Loaded from environment variables on Lambda cold start.
    In production, sensitive values come from SSM Parameter Store
    and are injected as Lambda environment variables by CDK.
    """
    aws_region: str                  = Field(default="ap-southeast-2", env="AWS_REGION")
    bedrock_model_id: str            = Field(default="anthropic.claude-3-5-sonnet-20241022-v2:0", env="BEDROCK_MODEL_ID")
    bedrock_region: str              = Field(default="us-east-1", env="BEDROCK_REGION")
    servicenow_instance: str         = Field(env="SERVICENOW_INSTANCE")
    servicenow_username: str         = Field(env="SERVICENOW_USERNAME")
    servicenow_password: str         = Field(env="SERVICENOW_PASSWORD")
    max_investigation_steps: int     = Field(default=10, env="MAX_INVESTIGATION_STEPS")
    default_lookback_minutes: int    = Field(default=60, env="DEFAULT_LOOKBACK_MINUTES")

    class Config:
        env_file = ".env"


# Singleton — import this everywhere
settings = Settings()


# ── Enums ────────────────────────────────────────────────

class Severity(str, Enum):
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


class InvestigationStatus(str, Enum):
    IN_PROGRESS = "in_progress"
    COMPLETED   = "completed"
    FAILED      = "failed"


# ── Lambda Event Models ───────────────────────────────────

class CloudWatchAlarmEvent(BaseModel):
    """
    Shape of the SNS message payload when a CloudWatch Alarm triggers.
    Lambda receives this wrapped in an SNS envelope.
    """
    alarm_name: str
    alarm_arn: str
    aws_account_id: str
    region: str
    new_state_value: Literal["ALARM", "OK", "INSUFFICIENT_DATA"]
    new_state_reason: str
    state_change_time: str            # ISO-8601 timestamp
    namespace: str                    # e.g. "AWS/EC2", "AWS/ECS", "AWS/RDS"
    metric_name: str
    dimensions: dict[str, str]        # e.g. {"InstanceId": "i-0abc123"}


class ManualTriggerEvent(BaseModel):
    """
    Shape for manually-triggered investigations via API Gateway or direct Lambda invocation.
    Useful for ad-hoc investigations without a CloudWatch Alarm.
    """
    incident_summary: str
    affected_resource_arn: str
    region: str
    servicenow_ticket: str            # INC or P-ticket number
    lookback_minutes: int = 60


# ── Investigation Models ──────────────────────────────────

class Finding(BaseModel):
    """A single finding produced during an investigation."""
    title: str
    description: str
    severity: Severity
    evidence: list[str] = Field(default_factory=list)   # Metric values, log excerpts, etc.
    recommended_action: str


class InvestigationReport(BaseModel):
    """
    The complete Root Cause Analysis (RCA) report produced by the agent.
    Posted to ServiceNow as a work note on the incident ticket.
    """
    incident_id: str
    alarm_name: str
    affected_resource: str
    region: str
    investigation_start: str
    investigation_end: str
    status: InvestigationStatus
    root_cause_summary: str
    findings: list[Finding]
    timeline: list[str]              # Ordered sequence of events discovered
    recommendations: list[str]
    plugins_used: list[str]          # Which plugins were called during investigation


# ── Plugin Result Models ──────────────────────────────────

class MetricDataPoint(BaseModel):
    timestamp: str
    value: float
    unit: str


class PluginResult(BaseModel):
    """Generic result returned by every plugin function."""
    success: bool
    plugin_name: str
    data: Optional[dict] = None
    error: Optional[str] = None
    summary: str                     # Human-readable summary for the agent to read
