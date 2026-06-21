# src/handler.py
# ─────────────────────────────────────────────────────────
# AWS Lambda entry point.
#
# Triggered by:
#   1. Amazon SNS → CloudWatch Alarm notification (primary)
#   2. Direct Lambda invocation or API Gateway (manual investigation)
#
# Event flow:
#   CloudWatch Alarm fires
#     → SNS topic receives the alarm notification
#       → Lambda is invoked with the SNS event envelope
#         → handler parses the alarm payload
#           → IncidentInvestigator.investigate() runs
#             → RCA posted to ServiceNow
# ─────────────────────────────────────────────────────────

import json
import re
from aws_lambda_powertools import Logger, Tracer, Metrics
from aws_lambda_powertools.metrics import MetricUnit
from aws_lambda_powertools.utilities.typing import LambdaContext

from src.models.schemas import CloudWatchAlarmEvent, ManualTriggerEvent
from src.agent.investigator import IncidentInvestigator

# Powertools — structured logging, X-Ray tracing, and CloudWatch metrics
logger  = Logger(service="aws-incident-investigator")
tracer  = Tracer(service="aws-incident-investigator")
metrics = Metrics(namespace="IncidentInvestigator")

# Initialise the investigator once (reused across warm Lambda invocations)
investigator = IncidentInvestigator()


@logger.inject_lambda_context(log_event=True)
@tracer.capture_lambda_handler
@metrics.log_metrics
def handler(event: dict, context: LambdaContext) -> dict:
    """
    Lambda handler — the first function AWS calls when an event arrives.

    Supports two event shapes:
      1. SNS envelope (from CloudWatch Alarm → SNS → Lambda)
      2. Direct invocation with ManualTriggerEvent shape
    """
    metrics.add_metric(name="InvestigationsStarted", unit=MetricUnit.Count, value=1)

    try:
        alarm_event, servicenow_ticket = _parse_event(event)

        logger.info(
            "Starting investigation",
            extra={
                "alarm_name": alarm_event.alarm_name,
                "region":     alarm_event.region,
                "ticket":     servicenow_ticket,
            }
        )

        report = investigator.investigate(alarm_event, servicenow_ticket)

        metrics.add_metric(name="InvestigationsCompleted", unit=MetricUnit.Count, value=1)
        logger.info("Investigation completed", extra={"plugins_used": report.plugins_used})

        return {
            "statusCode": 200,
            "body": json.dumps({
                "incident_id": report.incident_id,
                "status": report.status.value,
                "plugins_used": report.plugins_used,
                "investigation_duration_seconds": (
                    _iso_diff_seconds(report.investigation_start, report.investigation_end)
                ),
            })
        }

    except Exception as exc:
        metrics.add_metric(name="InvestigationsFailed", unit=MetricUnit.Count, value=1)
        logger.exception("Investigation failed", exc_info=exc)
        return {
            "statusCode": 500,
            "body": json.dumps({"error": str(exc)})
        }


def _parse_event(event: dict) -> tuple[CloudWatchAlarmEvent, str]:
    """
    Parses the Lambda event into a CloudWatchAlarmEvent and extracts
    the ServiceNow ticket number.

    Handles two event shapes:
      1. SNS envelope: {"Records": [{"Sns": {"Message": "<json>"}}]}
      2. Direct: the CloudWatchAlarmEvent fields or ManualTriggerEvent fields
    """
    # ── SNS envelope ──────────────────────────────────────────
    if "Records" in event:
        sns_record  = event["Records"][0]["Sns"]
        alarm_data  = json.loads(sns_record["Message"])

        # Extract the ServiceNow ticket from the AlarmDescription field.
        # Engineers should include the ticket number in the alarm description.
        # Format: "INC0012345: High CPU on prod-api-server" or just "INC0012345"
        description = alarm_data.get("AlarmDescription", "")
        ticket      = _extract_ticket_number(description) or "INC-UNKNOWN"

        alarm_event = CloudWatchAlarmEvent(
            alarm_name        = alarm_data["AlarmName"],
            alarm_arn         = alarm_data.get("AlarmArn", ""),
            aws_account_id    = alarm_data.get("AWSAccountId", ""),
            region            = alarm_data.get("Region", ""),
            new_state_value   = alarm_data["NewStateValue"],
            new_state_reason  = alarm_data.get("NewStateReason", ""),
            state_change_time = alarm_data.get("StateChangeTime", ""),
            namespace         = alarm_data.get("Trigger", {}).get("Namespace", ""),
            metric_name       = alarm_data.get("Trigger", {}).get("MetricName", ""),
            dimensions        = {
                d["name"]: d["value"]
                for d in alarm_data.get("Trigger", {}).get("Dimensions", [])
            },
        )
        return alarm_event, ticket

    # ── Direct / Manual invocation ────────────────────────────
    if "incident_summary" in event:
        manual = ManualTriggerEvent(**event)
        # Build a synthetic CloudWatchAlarmEvent for the investigator
        alarm_event = CloudWatchAlarmEvent(
            alarm_name        = f"MANUAL: {manual.incident_summary[:80]}",
            alarm_arn         = manual.affected_resource_arn,
            aws_account_id    = "",
            region            = manual.region,
            new_state_value   = "ALARM",
            new_state_reason  = manual.incident_summary,
            state_change_time = "",
            namespace         = "Manual",
            metric_name       = "ManualInvestigation",
            dimensions        = {"Resource": manual.affected_resource_arn},
        )
        return alarm_event, manual.servicenow_ticket

    # ── Raw CloudWatchAlarmEvent ──────────────────────────────
    ticket = _extract_ticket_number(event.get("AlarmDescription", "")) or "INC-UNKNOWN"
    return CloudWatchAlarmEvent(**event), ticket


def _extract_ticket_number(text: str) -> str | None:
    """
    Extracts a ServiceNow ticket number from a string.
    Matches INC followed by digits, or P followed by digits (P1, P2 incidents).
    Examples: INC0042891, INC-0042891, P0012345
    """
    match = re.search(r'\b(INC[-]?\d+|P\d{7})\b', text, re.IGNORECASE)
    return match.group(1).upper() if match else None


def _iso_diff_seconds(start: str, end: str) -> float:
    """Returns the number of seconds between two ISO-8601 timestamps."""
    from datetime import datetime
    fmt = "%Y-%m-%dT%H:%M:%S.%f%z"
    try:
        s = datetime.fromisoformat(start)
        e = datetime.fromisoformat(end)
        return round((e - s).total_seconds(), 1)
    except Exception:
        return 0.0
