# src/plugins/servicenow.py
# ─────────────────────────────────────────────────────────
# Write plugin: posts the completed RCA report to ServiceNow
# as a work note on the incident ticket.
#
# This is the ONLY plugin in the project that writes data.
# All other plugins are read-only. The agent calls this
# as the final step after completing the investigation.
#
# Authentication: basic auth (username + password from SSM).
# In production, consider OAuth or API key auth.
# ─────────────────────────────────────────────────────────

import httpx
from aws_lambda_powertools import Logger

from src.models.schemas import InvestigationReport, PluginResult, settings

logger = Logger(service="servicenow-plugin")


class ServiceNowPlugin:
    """
    Write plugin for posting RCA reports to ServiceNow.

    Posts a formatted work note to the incident ticket with:
      - Root cause summary
      - Detailed findings (one per anomaly detected)
      - Timeline of events
      - Recommended remediation actions
      - List of AWS plugins used during investigation
    """

    POST_RCA_TOOL_SPEC = {
        "name": "post_rca_to_servicenow",
        "description": (
            "Post the completed Root Cause Analysis (RCA) report to the ServiceNow "
            "incident ticket as a work note. "
            "Call this ONLY when the investigation is complete and all findings are documented. "
            "This is the final step of every investigation."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "ticket_number": {
                        "type": "string",
                        "description": "ServiceNow incident ticket number e.g. INC0042891 or P0012345"
                    },
                    "root_cause_summary": {
                        "type": "string",
                        "description": "One to three sentence plain-English summary of the root cause"
                    },
                    "findings": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "title":              {"type": "string"},
                                "description":        {"type": "string"},
                                "severity":           {"type": "string"},
                                "recommended_action": {"type": "string"},
                            }
                        },
                        "description": "List of investigation findings, each with title, description, severity, and recommended action"
                    },
                    "timeline": {
                        "type": "array", "items": {"type": "string"},
                        "description": "Ordered list of events discovered during the investigation"
                    },
                    "recommendations": {
                        "type": "array", "items": {"type": "string"},
                        "description": "Actionable recommendations to prevent recurrence"
                    },
                    "plugins_used": {
                        "type": "array", "items": {"type": "string"},
                        "description": "Names of the plugins called during the investigation"
                    },
                },
                "required": ["ticket_number", "root_cause_summary", "findings"]
            }
        }
    }

    def __init__(self):
        self._base_url = settings.servicenow_instance.rstrip("/")
        self._auth     = (settings.servicenow_username, settings.servicenow_password)

    def _format_work_note(
        self,
        root_cause_summary: str,
        findings: list[dict],
        timeline: list[str],
        recommendations: list[str],
        plugins_used: list[str],
    ) -> str:
        """
        Formats the RCA report into a ServiceNow-readable work note.
        Uses plain text with section headers — ServiceNow renders this cleanly.
        """
        lines = [
            "═══════════════════════════════════════════════",
            "  AWS AI INCIDENT INVESTIGATOR — RCA REPORT",
            "  Automated Root Cause Analysis",
            "═══════════════════════════════════════════════",
            "",
            "ROOT CAUSE SUMMARY",
            "──────────────────",
            root_cause_summary,
            "",
        ]

        if findings:
            lines += ["FINDINGS", "────────"]
            for i, f in enumerate(findings, 1):
                sev = f.get("severity", "medium").upper()
                lines += [
                    f"[{i}] {f.get('title', 'Finding')}  [Severity: {sev}]",
                    f"    {f.get('description', '')}",
                    f"    → Action: {f.get('recommended_action', '')}",
                    "",
                ]

        if timeline:
            lines += ["TIMELINE OF EVENTS", "──────────────────"]
            for item in timeline:
                lines.append(f"  • {item}")
            lines.append("")

        if recommendations:
            lines += ["RECOMMENDATIONS TO PREVENT RECURRENCE", "──────────────────────────────────────"]
            for i, rec in enumerate(recommendations, 1):
                lines.append(f"  {i}. {rec}")
            lines.append("")

        if plugins_used:
            lines += ["INVESTIGATION METHODS", "─────────────────────"]
            lines.append(f"  AWS services queried: {', '.join(plugins_used)}")
            lines.append("")

        lines += [
            "══════════════════════════════════════════",
            "  Generated by AWS AI Incident Investigator",
            "  Powered by Amazon Bedrock (Claude 3.5 Sonnet)",
            "══════════════════════════════════════════",
        ]

        return "\n".join(lines)

    def post_rca_to_servicenow(
        self,
        ticket_number: str,
        root_cause_summary: str,
        findings: list[dict],
        timeline: list[str] | None = None,
        recommendations: list[str] | None = None,
        plugins_used: list[str] | None = None,
    ) -> PluginResult:
        """
        Finds the ServiceNow incident by number and adds the RCA as a work note.

        Steps:
          1. Query the incident table by ticket number to get the sys_id
          2. PATCH the incident record to add a work note
        """
        try:
            # Step 1: find the incident sys_id by ticket number
            search_url = f"{self._base_url}/api/now/table/incident"
            search_resp = httpx.get(
                search_url,
                auth=self._auth,
                params={
                    "sysparm_query": f"number={ticket_number}",
                    "sysparm_fields": "sys_id,number,short_description,state",
                    "sysparm_limit": "1",
                },
                headers={"Accept": "application/json"},
                timeout=30,
            )
            search_resp.raise_for_status()
            records = search_resp.json().get("result", [])

            if not records:
                return PluginResult(
                    success=False, plugin_name="servicenow",
                    error=f"Ticket {ticket_number} not found",
                    summary=f"ServiceNow ticket {ticket_number} was not found. Check the ticket number."
                )

            sys_id = records[0]["sys_id"]
            logger.info(f"Found ServiceNow ticket {ticket_number} — sys_id: {sys_id}")

            # Step 2: format and post the work note
            work_note_text = self._format_work_note(
                root_cause_summary=root_cause_summary,
                findings=findings,
                timeline=timeline or [],
                recommendations=recommendations or [],
                plugins_used=plugins_used or [],
            )

            patch_url  = f"{self._base_url}/api/now/table/incident/{sys_id}"
            patch_resp = httpx.patch(
                patch_url,
                auth=self._auth,
                json={"work_notes": work_note_text},
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                timeout=30,
            )
            patch_resp.raise_for_status()

            logger.info(f"Successfully posted RCA to ServiceNow ticket {ticket_number}")
            return PluginResult(
                success=True, plugin_name="servicenow",
                data={"ticket_number": ticket_number, "sys_id": sys_id},
                summary=f"RCA report successfully posted to ServiceNow ticket {ticket_number} as a work note."
            )

        except httpx.HTTPStatusError as exc:
            logger.error(f"ServiceNow API error: {exc.response.status_code} — {exc.response.text}")
            return PluginResult(
                success=False, plugin_name="servicenow",
                error=f"HTTP {exc.response.status_code}: {exc.response.text[:200]}",
                summary=f"Failed to post to ServiceNow: HTTP {exc.response.status_code}"
            )
        except Exception as exc:
            logger.exception("ServiceNow post failed")
            return PluginResult(
                success=False, plugin_name="servicenow",
                error=str(exc), summary=f"ServiceNow post failed: {exc}"
            )
