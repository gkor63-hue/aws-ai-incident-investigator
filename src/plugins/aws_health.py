# src/plugins/aws_health.py
# ─────────────────────────────────────────────────────────
# Read-only plugin: queries the AWS Health API for service
# events and operational issues affecting the account.
#
# AWS Health API requires Business or Enterprise Support plan.
# Without it, only public health events are visible.
#
# IAM permissions required (read-only):
#   health:DescribeEvents
#   health:DescribeEventDetails
#   health:DescribeAffectedEntities
#
# NOTE: The Health API endpoint is ALWAYS us-east-1 regardless
#   of which region your resources are in. This is an AWS
#   requirement — the SDK handles it automatically.
# ─────────────────────────────────────────────────────────

import boto3
from datetime import datetime, timezone, timedelta
from aws_lambda_powertools import Logger

from src.models.schemas import PluginResult, settings

logger = Logger(service="aws-health-plugin")


class AWSHealthPlugin:
    """
    Read-only plugin for checking AWS Health events.

    AWS Health events tell you whether AWS itself is having
    problems — service degradations, maintenance windows,
    or infrastructure issues that may explain an incident
    that has nothing to do with your code.
    """

    TOOL_SPEC = {
        "name": "get_aws_health_events",
        "description": (
            "Check the AWS Health API for service events, outages, or maintenance "
            "windows that may be affecting your AWS resources. "
            "Always call this early in the investigation — an AWS service degradation "
            "is often the root cause of an incident that appears application-related. "
            "Returns open events for the account's region and services."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "services": {
                        "type": "array", "items": {"type": "string"},
                        "description": "AWS service codes to check e.g. ['EC2', 'ECS', 'RDS', 'LAMBDA', 'ELASTICLOADBALANCING']. Leave empty to check all services."
                    },
                    "region": {
                        "type": "string",
                        "description": "AWS region to check e.g. ap-southeast-2. Checks both region-specific and global events."
                    },
                    "lookback_hours": {
                        "type": "integer",
                        "description": "How many hours back to look for events (default 24)"
                    },
                },
                "required": []
            }
        }
    }

    ENTITY_TOOL_SPEC = {
        "name": "get_affected_entities",
        "description": (
            "Get the specific AWS resources (entities) affected by a known Health event. "
            "Use this after finding a relevant health event to confirm whether your "
            "specific resource (e.g. a particular EC2 instance) is listed as affected."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "event_arn": {"type": "string", "description": "The ARN of the Health event returned by get_aws_health_events"}
                },
                "required": ["event_arn"]
            }
        }
    }

    def __init__(self):
        # AWS Health API is always in us-east-1 — this is a hard AWS requirement
        self._health = boto3.client("health", region_name="us-east-1")

    def get_aws_health_events(
        self,
        services: list[str] | None = None,
        region: str | None = None,
        lookback_hours: int = 24,
    ) -> PluginResult:
        """
        Retrieves open AWS Health events for the account.

        Filters:
          - Event status: open or upcoming (not closed)
          - Start time: within the lookback window
          - Services: optionally filtered to specific AWS services
          - Regions: the specified region plus 'global' events
        """
        try:
            target_region = region or settings.aws_region
            since = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)

            filter_dict: dict = {
                "eventStatusCodes": ["open", "upcoming"],
                "startTimes": [{"from": since}],
                "regions": [target_region, "global"],
            }
            if services:
                filter_dict["services"] = [s.upper() for s in services]

            response = self._health.describe_events(filter=filter_dict)
            events   = response.get("events", [])

            if not events:
                return PluginResult(
                    success=True, plugin_name="aws_health",
                    data={"events": [], "count": 0},
                    summary=f"No open AWS Health events found for region {target_region} in the last {lookback_hours} hours. AWS infrastructure appears healthy."
                )

            # Enrich with event details
            arns = [e["arn"] for e in events[:10]]   # max 10 in one describe call
            details_response = self._health.describe_event_details(eventArns=arns)
            details_map = {
                d["event"]["arn"]: d["eventDescription"]["latestDescription"]
                for d in details_response.get("successfulSet", [])
            }

            enriched = []
            for evt in events:
                enriched.append({
                    "arn":         evt["arn"],
                    "service":     evt.get("service"),
                    "event_type":  evt.get("eventTypeCode"),
                    "region":      evt.get("region", "global"),
                    "status":      evt.get("statusCode"),
                    "start_time":  evt.get("startTime", "").isoformat() if hasattr(evt.get("startTime",""), "isoformat") else str(evt.get("startTime","")),
                    "description": details_map.get(evt["arn"], "No description available")[:500],
                })

            lines = [
                f"[{e['service']}] {e['event_type']} ({e['region']}) — Status: {e['status']}\n"
                f"  {e['description'][:200]}"
                for e in enriched
            ]
            summary = f"Found {len(events)} open AWS Health event(s):\n\n" + "\n\n".join(lines)

            logger.info(f"Found {len(events)} AWS Health events")
            return PluginResult(
                success=True, plugin_name="aws_health",
                data={"events": enriched, "count": len(enriched)},
                summary=summary
            )

        except self._health.exceptions.UnsupportedLocale:
            return PluginResult(
                success=False, plugin_name="aws_health",
                error="UnsupportedLocale",
                summary="AWS Health API returned UnsupportedLocale. This is usually a transient error — retry."
            )
        except Exception as exc:
            # If the account doesn't have Business/Enterprise Support, the API returns
            # SubscriptionRequiredException. Handle gracefully.
            if "SubscriptionRequiredException" in str(type(exc)):
                return PluginResult(
                    success=True, plugin_name="aws_health",
                    data={"events": [], "note": "Business/Enterprise Support required for account-specific events"},
                    summary="AWS Health account-specific events require Business or Enterprise Support plan. Only public events visible."
                )
            logger.exception("AWS Health query failed")
            return PluginResult(
                success=False, plugin_name="aws_health",
                error=str(exc), summary=f"Health API query failed: {exc}"
            )

    def get_affected_entities(self, event_arn: str) -> PluginResult:
        """Retrieves the specific AWS resources affected by a Health event."""
        try:
            response = self._health.describe_affected_entities(
                filter={"eventArns": [event_arn]}
            )
            entities = [
                {"entity_id": e.get("entityValue"), "status": e.get("statusCode")}
                for e in response.get("entities", [])
            ]
            return PluginResult(
                success=True, plugin_name="aws_health",
                data={"entities": entities},
                summary=f"Affected entities for this event: {[e['entity_id'] for e in entities]}"
            )
        except Exception as exc:
            return PluginResult(
                success=False, plugin_name="aws_health",
                error=str(exc), summary=f"Get affected entities failed: {exc}"
            )
