# src/plugins/cloudwatch_metrics.py
# ─────────────────────────────────────────────────────────
# Read-only plugin: queries Amazon CloudWatch for metric
# data during an incident window.
#
# Authentication:
#   Uses boto3 with the Lambda execution role — no credentials
#   in code. IAM policy grants cloudwatch:GetMetricData and
#   cloudwatch:GetMetricStatistics read-only.
#
# What this plugin does NOT do:
#   • Does not modify alarms or metrics
#   • Does not acknowledge or disable alarms
# ─────────────────────────────────────────────────────────

import logging
from datetime import datetime, timezone, timedelta

import boto3
from aws_lambda_powertools import Logger

from src.models.schemas import PluginResult, settings

logger = Logger(service="cloudwatch-metrics-plugin")


class CloudWatchMetricsPlugin:
    """
    Read-only plugin for querying CloudWatch metric data.

    The AI agent calls these functions to retrieve metric values
    during the incident window — CPU utilisation, error rates,
    request latency, memory usage, and so on.
    """

    # Tool definition sent to Bedrock so Claude knows this function exists
    TOOL_SPEC = {
        "name": "get_metric_statistics",
        "description": (
            "Retrieve CloudWatch metric statistics for a specific resource during the incident window. "
            "Use this to check CPU utilisation, memory usage, error rates, request latency, "
            "disk I/O, or any other CloudWatch metric. "
            "Always call this first to establish a performance baseline."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "namespace":    {"type": "string", "description": "CloudWatch namespace e.g. AWS/EC2, AWS/ECS, AWS/RDS, AWS/ApplicationELB"},
                    "metric_name":  {"type": "string", "description": "Metric name e.g. CPUUtilization, HealthyHostCount, DatabaseConnections"},
                    "dimensions":   {"type": "object", "description": "Key-value dimension pairs e.g. {\"InstanceId\": \"i-0abc123\"}"},
                    "start_time":   {"type": "string", "description": "ISO-8601 start time for the query window"},
                    "end_time":     {"type": "string", "description": "ISO-8601 end time for the query window"},
                    "period_seconds": {"type": "integer", "description": "Aggregation period in seconds (60, 300, 3600)"},
                    "statistic":    {"type": "string",  "description": "Statistic to retrieve: Average, Maximum, Minimum, Sum, SampleCount"},
                },
                "required": ["namespace", "metric_name", "dimensions", "start_time", "end_time"]
            }
        }
    }

    LIST_METRICS_TOOL_SPEC = {
        "name": "list_available_metrics",
        "description": (
            "List all CloudWatch metrics available for a given namespace and dimensions. "
            "Use this when you are unsure which metric names are available for a resource."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "namespace":  {"type": "string"},
                    "dimensions": {"type": "object"},
                },
                "required": ["namespace"]
            }
        }
    }

    def __init__(self):
        self._cw = boto3.client("cloudwatch", region_name=settings.aws_region)

    def get_metric_statistics(
        self,
        namespace: str,
        metric_name: str,
        dimensions: dict[str, str],
        start_time: str,
        end_time: str,
        period_seconds: int = 300,
        statistic: str = "Average",
    ) -> PluginResult:
        """
        Retrieves metric statistics from CloudWatch.

        Converts the dimension dict into the list format CloudWatch expects:
          {"InstanceId": "i-abc"} → [{"Name": "InstanceId", "Value": "i-abc"}]

        Returns a PluginResult with a human-readable summary the agent can use
        to reason about whether the metric showed anomalous behaviour.
        """
        try:
            dim_list = [{"Name": k, "Value": v} for k, v in dimensions.items()]

            response = self._cw.get_metric_statistics(
                Namespace=namespace,
                MetricName=metric_name,
                Dimensions=dim_list,
                StartTime=datetime.fromisoformat(start_time.replace("Z", "+00:00")),
                EndTime=datetime.fromisoformat(end_time.replace("Z", "+00:00")),
                Period=period_seconds,
                Statistics=[statistic],
            )

            datapoints = sorted(response["Datapoints"], key=lambda d: d["Timestamp"])

            if not datapoints:
                return PluginResult(
                    success=True,
                    plugin_name="cloudwatch_metrics",
                    data={"datapoints": []},
                    summary=f"No data found for {namespace}/{metric_name} in the specified window."
                )

            values = [dp[statistic] for dp in datapoints]
            avg    = sum(values) / len(values)
            peak   = max(values)
            trough = min(values)
            unit   = datapoints[0].get("Unit", "None")

            summary = (
                f"Metric: {namespace}/{metric_name} | Statistic: {statistic} | Unit: {unit}\n"
                f"Period: {start_time} → {end_time} ({len(datapoints)} datapoints, {period_seconds}s intervals)\n"
                f"Average: {avg:.2f}  |  Peak: {peak:.2f}  |  Trough: {trough:.2f}\n"
                f"Datapoints: {[round(v, 2) for v in values]}"
            )

            logger.info(f"Retrieved {len(datapoints)} datapoints for {metric_name}")

            return PluginResult(
                success=True,
                plugin_name="cloudwatch_metrics",
                data={
                    "namespace": namespace,
                    "metric_name": metric_name,
                    "statistic": statistic,
                    "average": round(avg, 2),
                    "peak": round(peak, 2),
                    "trough": round(trough, 2),
                    "unit": unit,
                    "datapoints": [
                        {"timestamp": dp["Timestamp"].isoformat(), "value": round(dp[statistic], 2)}
                        for dp in datapoints
                    ],
                },
                summary=summary
            )

        except Exception as exc:
            logger.exception("CloudWatch metrics query failed")
            return PluginResult(
                success=False,
                plugin_name="cloudwatch_metrics",
                error=str(exc),
                summary=f"Failed to retrieve {metric_name}: {exc}"
            )

    def list_available_metrics(
        self, namespace: str, dimensions: dict[str, str] | None = None
    ) -> PluginResult:
        """Lists all metric names available for a namespace and optional dimensions."""
        try:
            kwargs: dict = {"Namespace": namespace}
            if dimensions:
                kwargs["Dimensions"] = [{"Name": k, "Value": v} for k, v in dimensions.items()]

            response  = self._cw.list_metrics(**kwargs)
            names     = sorted({m["MetricName"] for m in response["Metrics"]})

            return PluginResult(
                success=True,
                plugin_name="cloudwatch_metrics",
                data={"metric_names": names},
                summary=f"Available metrics in {namespace}: {', '.join(names)}"
            )
        except Exception as exc:
            return PluginResult(
                success=False, plugin_name="cloudwatch_metrics",
                error=str(exc), summary=f"List metrics failed: {exc}"
            )
