# tests/test_handler.py
# Unit tests for the Lambda handler event parsing logic.

import json
import pytest
from unittest.mock import MagicMock, patch


SNS_EVENT = {
    "Records": [{
        "Sns": {
            "Message": json.dumps({
                "AlarmName": "HighCPU-prod-api",
                "AlarmArn": "arn:aws:cloudwatch:ap-southeast-2:123456789:alarm:HighCPU",
                "AlarmDescription": "INC0042891: CPU > 90% on prod-api-server",
                "AWSAccountId": "123456789012",
                "Region": "ap-southeast-2",
                "NewStateValue": "ALARM",
                "NewStateReason": "Threshold crossed: 1 datapoint >= 90",
                "StateChangeTime": "2026-06-01T12:00:00.000+0000",
                "Trigger": {
                    "Namespace": "AWS/EC2",
                    "MetricName": "CPUUtilization",
                    "Dimensions": [{"name": "InstanceId", "value": "i-0abc123"}],
                }
            })
        }
    }]
}


class TestHandlerEventParsing:

    def test_extract_ticket_from_sns_description(self):
        from src.handler import _extract_ticket_number
        assert _extract_ticket_number("INC0042891: High CPU") == "INC0042891"
        assert _extract_ticket_number("P0012345 production outage") == "P0012345"
        assert _extract_ticket_number("No ticket here") is None
        assert _extract_ticket_number("INC-0042891") == "INC-0042891"

    def test_parse_sns_event(self):
        from src.handler import _parse_event
        alarm_event, ticket = _parse_event(SNS_EVENT)

        assert alarm_event.alarm_name == "HighCPU-prod-api"
        assert alarm_event.new_state_value == "ALARM"
        assert alarm_event.region == "ap-southeast-2"
        assert alarm_event.metric_name == "CPUUtilization"
        assert alarm_event.dimensions == {"InstanceId": "i-0abc123"}
        assert ticket == "INC0042891"

    def test_parse_manual_event(self):
        from src.handler import _parse_event
        manual_event = {
            "incident_summary": "Database connectivity issues on prod-rds-01",
            "affected_resource_arn": "arn:aws:rds:ap-southeast-2:123:db:prod-rds-01",
            "region": "ap-southeast-2",
            "servicenow_ticket": "INC0099001",
            "lookback_minutes": 30,
        }
        alarm_event, ticket = _parse_event(manual_event)
        assert "Database connectivity" in alarm_event.alarm_name
        assert ticket == "INC0099001"
        assert alarm_event.region == "ap-southeast-2"

    def test_iso_diff_seconds(self):
        from src.handler import _iso_diff_seconds
        diff = _iso_diff_seconds(
            "2026-06-01T12:00:00.000000+00:00",
            "2026-06-01T12:05:30.000000+00:00",
        )
        assert diff == 330.0
