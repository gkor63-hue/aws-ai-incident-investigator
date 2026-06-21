# src/plugins/cloudwatch_logs.py
# ─────────────────────────────────────────────────────────
# Read-only plugin: runs CloudWatch Logs Insights queries
# to find errors, exceptions, and anomalies in log groups.
#
# IAM permissions required (read-only):
#   logs:StartQuery
#   logs:GetQueryResults
#   logs:DescribeLogGroups
# ─────────────────────────────────────────────────────────

import time
import boto3
from aws_lambda_powertools import Logger

from src.models.schemas import PluginResult, settings

logger = Logger(service="cloudwatch-logs-plugin")


class CloudWatchLogsPlugin:
    """
    Read-only plugin for querying application logs via CloudWatch Logs Insights.

    Logs Insights uses a SQL-like query language to search and aggregate
    log data. This plugin runs pre-built queries relevant to incident
    investigation and returns the results to the AI agent.
    """

    # ── Tool specs (sent to Bedrock so Claude knows these functions exist) ──

    QUERY_LOGS_TOOL_SPEC = {
        "name": "query_logs",
        "description": (
            "Run a CloudWatch Logs Insights query against one or more log groups. "
            "Use this to find error messages, exceptions, timeout patterns, or "
            "any log events that occurred during the incident window. "
            "Returns up to 100 matching log lines."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "log_group_names": {
                        "type": "array", "items": {"type": "string"},
                        "description": "List of CloudWatch log group names to search e.g. ['/aws/lambda/my-function', '/ecs/my-service']"
                    },
                    "query_string": {
                        "type": "string",
                        "description": "Logs Insights query string. Use filter @message like /ERROR/ to find errors, or stats count(*) by bin(5m) for volume analysis."
                    },
                    "start_time": {"type": "string", "description": "ISO-8601 start time"},
                    "end_time":   {"type": "string", "description": "ISO-8601 end time"},
                    "limit":      {"type": "integer", "description": "Maximum results to return (default 50, max 100)"},
                },
                "required": ["log_group_names", "query_string", "start_time", "end_time"]
            }
        }
    }

    LIST_LOG_GROUPS_TOOL_SPEC = {
        "name": "list_log_groups",
        "description": "List CloudWatch log groups matching a name prefix. Use this to discover which log groups exist for a service.",
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "prefix": {"type": "string", "description": "Log group name prefix e.g. '/aws/lambda/my-service' or '/ecs/my-app'"}
                },
                "required": ["prefix"]
            }
        }
    }

    # ── Common Logs Insights queries for investigation ──────
    # These are available as named queries the agent can reference.
    BUILT_IN_QUERIES = {
        "errors_last_hour":  "fields @timestamp, @message | filter @message like /ERROR|Exception|Error/ | sort @timestamp desc | limit 50",
        "timeouts":          "fields @timestamp, @message | filter @message like /timeout|timed out|TIMEOUT/ | sort @timestamp desc | limit 50",
        "error_rate_by_5m":  "stats count(*) as total, sum(ispresent(@message) and @message like /ERROR/) as errors by bin(5m)",
        "lambda_cold_starts":"filter @type = 'REPORT' | stats count(@initDuration) as cold_starts, avg(@initDuration) as avg_init_ms by bin(5m)",
        "lambda_errors":     "filter @type = 'REPORT' | filter ispresent(@errorMessage) | fields @timestamp, @errorMessage, @requestId | limit 50",
    }

    def __init__(self):
        self._logs = boto3.client("logs", region_name=settings.aws_region)

    def query_logs(
        self,
        log_group_names: list[str],
        query_string: str,
        start_time: str,
        end_time: str,
        limit: int = 50,
    ) -> PluginResult:
        """
        Runs a Logs Insights query and polls until results are available.

        Logs Insights queries are asynchronous — we start the query,
        then poll every 2 seconds until the status is Complete.
        Maximum wait: 30 seconds. Most queries complete in 2–5 seconds.
        """
        from datetime import datetime
        try:
            start_epoch = int(datetime.fromisoformat(start_time.replace("Z","+00:00")).timestamp())
            end_epoch   = int(datetime.fromisoformat(end_time.replace("Z","+00:00")).timestamp())

            # Start the query
            response = self._logs.start_query(
                logGroupNames=log_group_names,
                startTime=start_epoch,
                endTime=end_epoch,
                queryString=query_string,
                limit=min(limit, 100),
            )
            query_id = response["queryId"]
            logger.info(f"Started Logs Insights query: {query_id}")

            # Poll for results — max 15 attempts × 2 seconds = 30 seconds
            for attempt in range(15):
                time.sleep(2)
                result = self._logs.get_query_results(queryId=query_id)
                status = result["status"]
                if status in ("Complete", "Failed", "Cancelled"):
                    break

            if status != "Complete":
                return PluginResult(
                    success=False, plugin_name="cloudwatch_logs",
                    error=f"Query ended with status: {status}",
                    summary=f"Logs Insights query did not complete in time (status: {status})"
                )

            rows = result["results"]
            if not rows:
                return PluginResult(
                    success=True, plugin_name="cloudwatch_logs",
                    data={"rows": [], "count": 0},
                    summary=f"No log events matched the query in the specified window."
                )

            # Flatten each row from [{field, value}] list to {field: value} dict
            parsed_rows = [
                {item["field"]: item["value"] for item in row}
                for row in rows
            ]

            # Build a concise summary the agent can read
            sample_messages = [
                row.get("@message", row.get("@log", ""))[:200]
                for row in parsed_rows[:10]
            ]
            summary = (
                f"Found {len(rows)} log events across {len(log_group_names)} log group(s).\n"
                f"Query: {query_string[:150]}\n"
                f"Sample messages (first 10):\n" +
                "\n".join(f"  [{i+1}] {m}" for i, m in enumerate(sample_messages))
            )

            return PluginResult(
                success=True, plugin_name="cloudwatch_logs",
                data={"rows": parsed_rows, "count": len(rows)},
                summary=summary
            )

        except Exception as exc:
            logger.exception("Logs Insights query failed")
            return PluginResult(
                success=False, plugin_name="cloudwatch_logs",
                error=str(exc), summary=f"Log query failed: {exc}"
            )

    def list_log_groups(self, prefix: str) -> PluginResult:
        """Lists log group names matching a prefix."""
        try:
            response = self._logs.describe_log_groups(logGroupNamePrefix=prefix, limit=20)
            groups   = [g["logGroupName"] for g in response["logGroups"]]
            return PluginResult(
                success=True, plugin_name="cloudwatch_logs",
                data={"log_groups": groups},
                summary=f"Log groups matching '{prefix}': {', '.join(groups) or 'None found'}"
            )
        except Exception as exc:
            return PluginResult(
                success=False, plugin_name="cloudwatch_logs",
                error=str(exc), summary=f"List log groups failed: {exc}"
            )
