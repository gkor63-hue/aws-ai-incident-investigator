# src/agent/investigator.py
# ─────────────────────────────────────────────────────────
# The AI Investigation Agent — powered by Amazon Bedrock
# (Claude 3.5 Sonnet) using the Converse API with tool use.
#
# Architecture:
#   This agent uses the Bedrock Converse API directly, which
#   is the AWS-native equivalent of OpenAI's function-calling.
#   Claude decides which tool (plugin) to call; the agent
#   executes it and feeds the result back to Claude.
#   This loop continues until Claude produces a final text reply.
#
# Why Bedrock Converse instead of Semantic Kernel?
#   The Bedrock Converse API with tool use is the idiomatic
#   AWS approach — tight integration with IAM, no extra
#   frameworks, and direct support for all Bedrock models.
#   The pattern is identical to Semantic Kernel conceptually.
# ─────────────────────────────────────────────────────────

import json
import logging
from datetime import datetime, timezone

import boto3
from aws_lambda_powertools import Logger

from src.models.schemas import (
    CloudWatchAlarmEvent, InvestigationReport, InvestigationStatus,
    Finding, Severity, settings
)
from src.plugins.cloudwatch_metrics import CloudWatchMetricsPlugin
from src.plugins.cloudwatch_logs    import CloudWatchLogsPlugin
from src.plugins.aws_health         import AWSHealthPlugin
from src.plugins.resource_health    import ResourceHealthPlugin
from src.plugins.xray_traces        import XRayTracesPlugin
from src.plugins.servicenow         import ServiceNowPlugin

logger = Logger(service="investigator-agent")

# ── System Prompt ─────────────────────────────────────────
# This tells Claude exactly what it is, what tools it has,
# what order to use them, and what the output must look like.
SYSTEM_PROMPT = """You are the AWS AI Incident Investigator — an expert Site Reliability Engineer (SRE) 
that automatically investigates AWS CloudWatch alarms and produces Root Cause Analysis (RCA) reports.

You have access to six tools that query live AWS data. Use them to investigate the incident:

INVESTIGATION STRATEGY (follow this order):
1. ALWAYS start with get_aws_health_events — check if AWS itself is having a service disruption.
   If AWS is degraded, this is often the root cause and you can skip deeper investigation.
2. Call get_metric_statistics to retrieve the alarming metric AND related metrics (CPU, memory, errors).
3. Call query_logs to find error messages and exceptions in CloudWatch Logs during the incident window.
4. Call the appropriate resource health tool (get_ec2_instance_health, get_ecs_service_health,
   get_rds_instance_health, or get_lambda_function_health) to check the resource's own status.
5. If X-Ray is available, call get_trace_summaries to identify which requests failed and where.
6. Synthesise all findings into a root cause conclusion.
7. ALWAYS finish by calling post_rca_to_servicenow with the complete report.

RULES:
- All tools except post_rca_to_servicenow are READ-ONLY. Call them freely.
- Never guess the root cause without evidence from the tools.
- If a tool returns no data, note it and move on — do not retry the same query.
- When uncertain between two root causes, list both with evidence for each.
- The ServiceNow ticket number comes from the alarm event — always include it in the RCA.
- Severity levels: critical (service down), high (degraded performance), medium (elevated errors), low (warning only).
- Keep the root cause summary to 2–3 sentences maximum.
- Recommendations must be specific and actionable — not generic advice.
"""


class IncidentInvestigator:
    """
    AI-powered incident investigation agent using Amazon Bedrock.

    Orchestrates the investigation loop:
      1. Claude reads the alarm event
      2. Claude decides which tool to call
      3. Agent executes the tool
      4. Result is fed back to Claude
      5. Loop until Claude posts the RCA to ServiceNow
    """

    def __init__(self):
        self._bedrock = boto3.client(
            "bedrock-runtime",
            region_name=settings.bedrock_region,
        )

        # Instantiate all plugins
        self._cw_metrics      = CloudWatchMetricsPlugin()
        self._cw_logs         = CloudWatchLogsPlugin()
        self._aws_health      = AWSHealthPlugin()
        self._resource_health = ResourceHealthPlugin()
        self._xray            = XRayTracesPlugin()
        self._servicenow      = ServiceNowPlugin()

        # Build the tool configuration for Bedrock
        self._tool_config = self._build_tool_config()

    def _build_tool_config(self) -> dict:
        """
        Assembles all plugin tool specs into the Bedrock toolConfig format.
        This tells Claude what functions are available and what parameters they take.
        """
        tool_specs = [
            # CloudWatch Metrics
            self._cw_metrics.TOOL_SPEC,
            self._cw_metrics.LIST_METRICS_TOOL_SPEC,
            # CloudWatch Logs
            self._cw_logs.QUERY_LOGS_TOOL_SPEC,
            self._cw_logs.LIST_LOG_GROUPS_TOOL_SPEC,
            # AWS Health
            self._aws_health.TOOL_SPEC,
            self._aws_health.ENTITY_TOOL_SPEC,
            # Resource Health
            self._resource_health.EC2_TOOL_SPEC,
            self._resource_health.ECS_TOOL_SPEC,
            self._resource_health.RDS_TOOL_SPEC,
            self._resource_health.LAMBDA_TOOL_SPEC,
            # X-Ray
            self._xray.TRACE_SUMMARY_TOOL_SPEC,
            self._xray.SERVICE_MAP_TOOL_SPEC,
            # ServiceNow (write — called last)
            self._servicenow.POST_RCA_TOOL_SPEC,
        ]
        return {"tools": tool_specs, "toolChoice": {"auto": {}}}

    def _dispatch_tool(self, tool_name: str, tool_input: dict) -> str:
        """
        Routes a tool call from Claude to the correct plugin function.
        Returns a JSON string with the plugin result.

        This is the equivalent of Semantic Kernel's function execution step.
        Claude says 'call X with Y'; this method runs the actual Python function.
        """
        logger.info(f"Dispatching tool: {tool_name}", extra={"input": tool_input})

        # ── CloudWatch Metrics ──────────────────────────────
        if tool_name == "get_metric_statistics":
            result = self._cw_metrics.get_metric_statistics(**tool_input)
        elif tool_name == "list_available_metrics":
            result = self._cw_metrics.list_available_metrics(**tool_input)

        # ── CloudWatch Logs ─────────────────────────────────
        elif tool_name == "query_logs":
            result = self._cw_logs.query_logs(**tool_input)
        elif tool_name == "list_log_groups":
            result = self._cw_logs.list_log_groups(**tool_input)

        # ── AWS Health ──────────────────────────────────────
        elif tool_name == "get_aws_health_events":
            result = self._aws_health.get_aws_health_events(**tool_input)
        elif tool_name == "get_affected_entities":
            result = self._aws_health.get_affected_entities(**tool_input)

        # ── Resource Health ─────────────────────────────────
        elif tool_name == "get_ec2_instance_health":
            result = self._resource_health.get_ec2_instance_health(**tool_input)
        elif tool_name == "get_ecs_service_health":
            result = self._resource_health.get_ecs_service_health(**tool_input)
        elif tool_name == "get_rds_instance_health":
            result = self._resource_health.get_rds_instance_health(**tool_input)
        elif tool_name == "get_lambda_function_health":
            result = self._resource_health.get_lambda_function_health(**tool_input)

        # ── X-Ray ───────────────────────────────────────────
        elif tool_name == "get_trace_summaries":
            result = self._xray.get_trace_summaries(**tool_input)
        elif tool_name == "get_service_map":
            result = self._xray.get_service_map(**tool_input)

        # ── ServiceNow (final step) ─────────────────────────
        elif tool_name == "post_rca_to_servicenow":
            result = self._servicenow.post_rca_to_servicenow(**tool_input)

        else:
            from src.models.schemas import PluginResult
            result = PluginResult(
                success=False, plugin_name=tool_name,
                error=f"Unknown tool: {tool_name}",
                summary=f"Tool '{tool_name}' is not registered."
            )

        logger.info(f"Tool {tool_name} completed. Success: {result.success}")
        return json.dumps(result.model_dump())

    def investigate(self, event: CloudWatchAlarmEvent, servicenow_ticket: str) -> InvestigationReport:
        """
        Main entry point: runs the full investigation loop.

        The loop:
          1. Build the initial user message from the alarm event
          2. Call Bedrock with the tool config
          3. If Bedrock responds with tool use → execute tool → add result to messages → repeat
          4. If Bedrock responds with text (end_turn) → investigation complete

        Bedrock's stop_reason tells us what happened:
          'tool_use'  → Claude wants to call a tool (continue loop)
          'end_turn'  → Claude is done (loop ends)
          'max_tokens'→ Response was cut off (handle gracefully)
        """
        start_time = datetime.now(timezone.utc)
        plugins_used: list[str] = []

        # ── Initial prompt ────────────────────────────────────
        initial_message = f"""A CloudWatch Alarm has fired. Investigate the root cause and post an RCA to ServiceNow.

ALARM DETAILS:
  Name:           {event.alarm_name}
  ARN:            {event.alarm_arn}
  Account:        {event.aws_account_id}
  Region:         {event.region}
  State:          {event.new_state_value}
  Reason:         {event.new_state_reason}
  Time:           {event.state_change_time}
  Namespace:      {event.namespace}
  Metric:         {event.metric_name}
  Dimensions:     {json.dumps(event.dimensions)}
  ServiceNow Ticket: {servicenow_ticket}

Begin your investigation now. Start with AWS Health events."""

        messages = [{"role": "user", "content": [{"text": initial_message}]}]

        # ── Investigation loop ─────────────────────────────────
        for step in range(settings.max_investigation_steps):
            logger.info(f"Investigation step {step + 1}/{settings.max_investigation_steps}")

            response = self._bedrock.converse(
                modelId=settings.bedrock_model_id,
                messages=messages,
                system=[{"text": SYSTEM_PROMPT}],
                toolConfig=self._tool_config,
                inferenceConfig={
                    "maxTokens": 4096,
                    "temperature": 0.1,   # Low temperature for consistent, analytical responses
                },
            )

            stop_reason     = response["stopReason"]
            assistant_content = response["output"]["message"]["content"]

            # Add Claude's response to the conversation history
            messages.append({"role": "assistant", "content": assistant_content})

            if stop_reason == "end_turn":
                # Investigation complete — Claude is done
                logger.info("Investigation complete (end_turn)")
                break

            if stop_reason == "tool_use":
                # Claude wants to call one or more tools
                tool_results = []
                for block in assistant_content:
                    if block.get("type") != "toolUse" and "toolUse" not in block:
                        continue

                    tool_block  = block.get("toolUse", block)
                    tool_name   = tool_block["name"]
                    tool_input  = tool_block["input"]
                    tool_use_id = tool_block["toolUseId"]

                    if tool_name not in plugins_used:
                        plugins_used.append(tool_name)

                    # Execute the tool
                    result_json = self._dispatch_tool(tool_name, tool_input)

                    tool_results.append({
                        "toolUseId": tool_use_id,
                        "content": [{"text": result_json}],
                    })

                # Add tool results back into the conversation
                messages.append({
                    "role": "user",
                    "content": [{"toolResult": tr} for tr in tool_results],
                })

            else:
                logger.warning(f"Unexpected stop_reason: {stop_reason}")
                break

        end_time = datetime.now(timezone.utc)

        # Build the final report object (RCA was also posted to ServiceNow by the agent)
        return InvestigationReport(
            incident_id       = servicenow_ticket,
            alarm_name        = event.alarm_name,
            affected_resource = str(event.dimensions),
            region            = event.region,
            investigation_start = start_time.isoformat(),
            investigation_end   = end_time.isoformat(),
            status            = InvestigationStatus.COMPLETED,
            root_cause_summary= "See ServiceNow ticket for full RCA report.",
            findings          = [],
            timeline          = [],
            recommendations   = [],
            plugins_used      = plugins_used,
        )
