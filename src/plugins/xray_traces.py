# src/plugins/xray_traces.py
# ─────────────────────────────────────────────────────────
# Read-only plugin: retrieves AWS X-Ray trace summaries and
# service map data to identify slow or erroring requests.
#
# X-Ray is the AWS equivalent of Azure Application Insights
# distributed tracing. It records end-to-end request paths
# across Lambda, API Gateway, ECS, EC2, and other services.
#
# IAM permissions required (read-only):
#   xray:GetTraceSummaries
#   xray:GetServiceGraph
#   xray:BatchGetTraces
# ─────────────────────────────────────────────────────────

import boto3
from datetime import datetime, timezone, timedelta
from aws_lambda_powertools import Logger

from src.models.schemas import PluginResult, settings

logger = Logger(service="xray-plugin")


class XRayTracesPlugin:
    """
    Read-only plugin for retrieving X-Ray trace data.

    X-Ray traces show the full journey of a request through
    your architecture — which services it touched, how long
    each segment took, and where errors occurred. This is
    invaluable for diagnosing latency spikes and error cascades.
    """

    TRACE_SUMMARY_TOOL_SPEC = {
        "name": "get_trace_summaries",
        "description": (
            "Retrieve X-Ray trace summaries for a time window. "
            "Returns traces filtered by error or fault status, with response time, "
            "service name, and error details. "
            "Use this to identify which requests were failing or slow during the incident."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "start_time":  {"type": "string", "description": "ISO-8601 start time"},
                    "end_time":    {"type": "string", "description": "ISO-8601 end time"},
                    "filter_expression": {
                        "type": "string",
                        "description": "X-Ray filter expression e.g. 'responsetime > 5' or 'error = true' or 'service(\"my-service\")'. Leave empty for all traces."
                    },
                    "sampling": {
                        "type": "boolean",
                        "description": "Whether to apply sampling (default true). Set false for complete data on short windows."
                    }
                },
                "required": ["start_time", "end_time"]
            }
        }
    }

    SERVICE_MAP_TOOL_SPEC = {
        "name": "get_service_map",
        "description": (
            "Retrieve the X-Ray service map — a graph of all services that handled requests "
            "during the time window, including their error rates and response times. "
            "Use this to identify which service in the call chain had the highest error rate."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "start_time": {"type": "string", "description": "ISO-8601 start time"},
                    "end_time":   {"type": "string", "description": "ISO-8601 end time"},
                },
                "required": ["start_time", "end_time"]
            }
        }
    }

    def __init__(self):
        self._xray = boto3.client("xray", region_name=settings.aws_region)

    def get_trace_summaries(
        self,
        start_time: str,
        end_time: str,
        filter_expression: str | None = None,
        sampling: bool = True,
    ) -> PluginResult:
        """
        Retrieves X-Ray trace summaries for the incident window.

        Traces are returned with:
          - Trace ID (can be used to fetch full trace details)
          - Total response time
          - Whether the trace had an error, fault, or throttle
          - The root service name
          - HTTP status code if applicable
        """
        try:
            start_dt = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
            end_dt   = datetime.fromisoformat(end_time.replace("Z", "+00:00"))

            kwargs: dict = {
                "StartTime": start_dt,
                "EndTime":   end_dt,
                "Sampling":  sampling,
            }
            if filter_expression:
                kwargs["FilterExpression"] = filter_expression

            response = self._xray.get_trace_summaries(**kwargs)
            summaries = response.get("TraceSummaries", [])

            if not summaries:
                return PluginResult(
                    success=True, plugin_name="xray",
                    data={"traces": [], "count": 0},
                    summary=f"No X-Ray traces found for the specified window. X-Ray may not be enabled on this service."
                )

            # Summarise key statistics
            error_count   = sum(1 for t in summaries if t.get("HasError"))
            fault_count   = sum(1 for t in summaries if t.get("HasFault"))
            throttle_count= sum(1 for t in summaries if t.get("HasThrottle"))
            durations     = [t.get("Duration", 0) for t in summaries]
            avg_duration  = sum(durations) / len(durations) if durations else 0
            max_duration  = max(durations) if durations else 0

            # Top 10 slowest or most interesting traces
            top_traces = sorted(
                summaries,
                key=lambda t: (t.get("HasFault", False), t.get("HasError", False), -t.get("Duration", 0)),
                reverse=True
            )[:10]

            parsed_top = []
            for t in top_traces:
                http = t.get("Http", {})
                parsed_top.append({
                    "trace_id":   t["Id"],
                    "duration_s": round(t.get("Duration", 0), 3),
                    "has_error":  t.get("HasError", False),
                    "has_fault":  t.get("HasFault", False),
                    "has_throttle": t.get("HasThrottle", False),
                    "http_status": http.get("HttpStatus"),
                    "http_url":    http.get("HttpURL", "")[:100],
                    "root_service": t.get("RootCauseDepth"),
                })

            summary = (
                f"X-Ray Traces: {len(summaries)} total | Errors: {error_count} | Faults: {fault_count} | Throttles: {throttle_count}\n"
                f"Duration — Avg: {avg_duration:.2f}s | Max: {max_duration:.2f}s\n"
                f"Top traces by severity:\n" +
                "\n".join(
                    f"  [{t['trace_id'][:16]}...] {t['duration_s']}s "
                    f"{'ERROR' if t['has_error'] else ''} {'FAULT' if t['has_fault'] else ''} "
                    f"{'THROTTLE' if t['has_throttle'] else ''} HTTP:{t['http_status']}"
                    for t in parsed_top
                )
            )

            return PluginResult(
                success=True, plugin_name="xray",
                data={
                    "total_traces": len(summaries),
                    "error_count":  error_count,
                    "fault_count":  fault_count,
                    "throttle_count": throttle_count,
                    "avg_duration_s": round(avg_duration, 3),
                    "max_duration_s": round(max_duration, 3),
                    "top_traces":   parsed_top,
                },
                summary=summary
            )

        except Exception as exc:
            logger.exception("X-Ray trace query failed")
            return PluginResult(
                success=False, plugin_name="xray",
                error=str(exc), summary=f"X-Ray query failed: {exc}"
            )

    def get_service_map(self, start_time: str, end_time: str) -> PluginResult:
        """Retrieves the X-Ray service map for the incident window."""
        try:
            start_dt = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
            end_dt   = datetime.fromisoformat(end_time.replace("Z", "+00:00"))

            response = self._xray.get_service_graph(StartTime=start_dt, EndTime=end_dt)
            services = response.get("Services", [])

            parsed = []
            for svc in services:
                stats = svc.get("SummaryStatistics", {})
                parsed.append({
                    "name":          svc.get("Name", "unknown"),
                    "type":          svc.get("Type", "unknown"),
                    "ok_count":      stats.get("OkCount", 0),
                    "error_count":   stats.get("ErrorStatistics", {}).get("TotalCount", 0),
                    "fault_count":   stats.get("FaultStatistics", {}).get("TotalCount", 0),
                    "total_count":   stats.get("TotalCount", 0),
                    "avg_response_ms": round(stats.get("TotalResponseTime", 0) / max(stats.get("TotalCount", 1), 1) * 1000, 1),
                })

            lines = [
                f"  {p['name']} ({p['type']}): {p['total_count']} requests, "
                f"{p['error_count']} errors, {p['fault_count']} faults, "
                f"avg {p['avg_response_ms']}ms"
                for p in parsed
            ]
            return PluginResult(
                success=True, plugin_name="xray",
                data={"services": parsed},
                summary="X-Ray Service Map:\n" + "\n".join(lines)
            )
        except Exception as exc:
            return PluginResult(
                success=False, plugin_name="xray",
                error=str(exc), summary=f"Service map query failed: {exc}"
            )
