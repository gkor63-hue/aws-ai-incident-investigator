# tests/test_plugins.py
# ─────────────────────────────────────────────────────────
# Unit tests for all read-only plugins.
# All AWS SDK calls are mocked — no real AWS account needed.
# ─────────────────────────────────────────────────────────

import json
import pytest
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone


# ── CloudWatch Metrics ────────────────────────────────────

class TestCloudWatchMetricsPlugin:

    @patch("src.plugins.cloudwatch_metrics.boto3")
    def test_get_metric_statistics_success(self, mock_boto3):
        from src.plugins.cloudwatch_metrics import CloudWatchMetricsPlugin

        mock_cw = MagicMock()
        mock_boto3.client.return_value = mock_cw

        mock_cw.get_metric_statistics.return_value = {
            "Datapoints": [
                {"Timestamp": datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc), "Average": 85.5, "Unit": "Percent"},
                {"Timestamp": datetime(2026, 6, 1, 12, 5, tzinfo=timezone.utc), "Average": 92.1, "Unit": "Percent"},
                {"Timestamp": datetime(2026, 6, 1, 12,10, tzinfo=timezone.utc), "Average": 78.3, "Unit": "Percent"},
            ]
        }

        plugin = CloudWatchMetricsPlugin()
        result = plugin.get_metric_statistics(
            namespace="AWS/EC2",
            metric_name="CPUUtilization",
            dimensions={"InstanceId": "i-0abc123"},
            start_time="2026-06-01T12:00:00Z",
            end_time="2026-06-01T13:00:00Z",
        )

        assert result.success is True
        assert result.data["average"] == round((85.5 + 92.1 + 78.3) / 3, 2)
        assert result.data["peak"] == 92.1
        assert result.data["metric_name"] == "CPUUtilization"
        assert "85.5" in result.summary or "92" in result.summary

    @patch("src.plugins.cloudwatch_metrics.boto3")
    def test_get_metric_statistics_no_data(self, mock_boto3):
        from src.plugins.cloudwatch_metrics import CloudWatchMetricsPlugin
        mock_cw = MagicMock()
        mock_boto3.client.return_value = mock_cw
        mock_cw.get_metric_statistics.return_value = {"Datapoints": []}

        plugin = CloudWatchMetricsPlugin()
        result = plugin.get_metric_statistics(
            namespace="AWS/EC2", metric_name="CPUUtilization",
            dimensions={}, start_time="2026-06-01T12:00:00Z", end_time="2026-06-01T13:00:00Z",
        )
        assert result.success is True
        assert result.data["datapoints"] == []
        assert "No data" in result.summary

    @patch("src.plugins.cloudwatch_metrics.boto3")
    def test_get_metric_statistics_api_error(self, mock_boto3):
        from src.plugins.cloudwatch_metrics import CloudWatchMetricsPlugin
        mock_cw = MagicMock()
        mock_boto3.client.return_value = mock_cw
        mock_cw.get_metric_statistics.side_effect = Exception("AccessDenied")

        plugin = CloudWatchMetricsPlugin()
        result = plugin.get_metric_statistics(
            namespace="AWS/EC2", metric_name="CPUUtilization",
            dimensions={}, start_time="2026-06-01T12:00:00Z", end_time="2026-06-01T13:00:00Z",
        )
        assert result.success is False
        assert "AccessDenied" in result.error


# ── CloudWatch Logs ───────────────────────────────────────

class TestCloudWatchLogsPlugin:

    @patch("src.plugins.cloudwatch_logs.boto3")
    @patch("src.plugins.cloudwatch_logs.time")
    def test_query_logs_success(self, mock_time, mock_boto3):
        from src.plugins.cloudwatch_logs import CloudWatchLogsPlugin
        mock_logs = MagicMock()
        mock_boto3.client.return_value = mock_logs
        mock_time.sleep = MagicMock()

        mock_logs.start_query.return_value = {"queryId": "test-query-id-123"}
        mock_logs.get_query_results.return_value = {
            "status": "Complete",
            "results": [
                [{"field": "@timestamp", "value": "2026-06-01 12:00:00"}, {"field": "@message", "value": "ERROR: Connection refused"}],
                [{"field": "@timestamp", "value": "2026-06-01 12:01:00"}, {"field": "@message", "value": "ERROR: Timeout after 30s"}],
            ]
        }

        plugin = CloudWatchLogsPlugin()
        result = plugin.query_logs(
            log_group_names=["/aws/lambda/prod-api"],
            query_string="filter @message like /ERROR/",
            start_time="2026-06-01T12:00:00Z",
            end_time="2026-06-01T13:00:00Z",
        )

        assert result.success is True
        assert result.data["count"] == 2
        assert "ERROR" in result.summary

    @patch("src.plugins.cloudwatch_logs.boto3")
    @patch("src.plugins.cloudwatch_logs.time")
    def test_query_logs_no_results(self, mock_time, mock_boto3):
        from src.plugins.cloudwatch_logs import CloudWatchLogsPlugin
        mock_logs = MagicMock()
        mock_boto3.client.return_value = mock_logs
        mock_time.sleep = MagicMock()

        mock_logs.start_query.return_value = {"queryId": "qid"}
        mock_logs.get_query_results.return_value = {"status": "Complete", "results": []}

        plugin = CloudWatchLogsPlugin()
        result = plugin.query_logs(
            log_group_names=["/aws/lambda/prod-api"],
            query_string="filter @message like /ERROR/",
            start_time="2026-06-01T12:00:00Z",
            end_time="2026-06-01T13:00:00Z",
        )
        assert result.success is True
        assert result.data["count"] == 0


# ── Resource Health ───────────────────────────────────────

class TestResourceHealthPlugin:

    @patch("src.plugins.resource_health.boto3")
    def test_get_ec2_instance_health_healthy(self, mock_boto3):
        from src.plugins.resource_health import ResourceHealthPlugin
        mock_ec2 = MagicMock()
        mock_boto3.client.return_value = mock_ec2

        mock_ec2.describe_instance_status.return_value = {
            "InstanceStatuses": [{
                "InstanceId": "i-0abc123",
                "InstanceState": {"Name": "running"},
                "SystemStatus": {"Status": "ok"},
                "InstanceStatus": {"Status": "ok"},
            }]
        }
        mock_ec2.describe_instances.return_value = {
            "Reservations": [{"Instances": [{
                "InstanceId": "i-0abc123",
                "InstanceType": "t3.medium",
                "Placement": {"AvailabilityZone": "ap-southeast-2a"},
                "PrivateIpAddress": "10.0.1.100",
                "LaunchTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
            }]}]
        }

        plugin = ResourceHealthPlugin()
        result = plugin.get_ec2_instance_health(instance_ids=["i-0abc123"])

        assert result.success is True
        assert result.data["instances"][0]["state"] == "running"
        assert result.data["instances"][0]["system_check"] == "ok"

    @patch("src.plugins.resource_health.boto3")
    def test_get_ecs_service_degraded(self, mock_boto3):
        from src.plugins.resource_health import ResourceHealthPlugin
        mock_ecs = MagicMock()
        mock_boto3.client.return_value = mock_ecs

        mock_ecs.describe_services.return_value = {
            "services": [{
                "serviceName": "prod-api",
                "status": "ACTIVE",
                "runningCount": 1,
                "desiredCount": 3,
                "launchType": "FARGATE",
                "deployments": [{"id": "d-abc", "status": "PRIMARY", "runningCount": 1, "desiredCount": 3, "failedTasks": 4, "createdAt": datetime(2026, 6, 1, tzinfo=timezone.utc)}],
                "events": [{"createdAt": datetime(2026, 6, 1, tzinfo=timezone.utc), "message": "service prod-api was unable to place a task"}],
            }]
        }

        plugin = ResourceHealthPlugin()
        result = plugin.get_ecs_service_health(cluster_name="prod-cluster", service_name="prod-api")

        assert result.success is True
        assert result.data["running"] == 1
        assert result.data["desired"] == 3
        assert "WARNING" in result.summary


# ── AWS Health ────────────────────────────────────────────

class TestAWSHealthPlugin:

    @patch("src.plugins.aws_health.boto3")
    def test_no_health_events(self, mock_boto3):
        from src.plugins.aws_health import AWSHealthPlugin
        mock_health = MagicMock()
        mock_boto3.client.return_value = mock_health
        mock_health.describe_events.return_value = {"events": []}

        plugin = AWSHealthPlugin()
        result = plugin.get_aws_health_events(region="ap-southeast-2")

        assert result.success is True
        assert result.data["count"] == 0
        assert "healthy" in result.summary.lower()


# ── ServiceNow ────────────────────────────────────────────

class TestServiceNowPlugin:

    @patch("src.plugins.servicenow.httpx")
    def test_post_rca_success(self, mock_httpx):
        from src.plugins.servicenow import ServiceNowPlugin

        # Mock search response
        search_response = MagicMock()
        search_response.json.return_value = {"result": [{"sys_id": "abc123sys", "number": "INC0042891", "short_description": "High CPU", "state": "1"}]}
        search_response.raise_for_status = MagicMock()

        # Mock patch response
        patch_response = MagicMock()
        patch_response.raise_for_status = MagicMock()

        mock_httpx.get.return_value = search_response
        mock_httpx.patch.return_value = patch_response

        plugin = ServiceNowPlugin()
        result = plugin.post_rca_to_servicenow(
            ticket_number="INC0042891",
            root_cause_summary="High CPU caused by memory leak in the order processing service.",
            findings=[{"title": "CPU spike", "description": "CPU hit 95%", "severity": "high", "recommended_action": "Restart the service"}],
        )

        assert result.success is True
        assert "INC0042891" in result.summary
        mock_httpx.patch.assert_called_once()

    @patch("src.plugins.servicenow.httpx")
    def test_post_rca_ticket_not_found(self, mock_httpx):
        from src.plugins.servicenow import ServiceNowPlugin

        search_response = MagicMock()
        search_response.json.return_value = {"result": []}
        search_response.raise_for_status = MagicMock()
        mock_httpx.get.return_value = search_response

        plugin = ServiceNowPlugin()
        result = plugin.post_rca_to_servicenow(
            ticket_number="INC9999999",
            root_cause_summary="Test.",
            findings=[],
        )

        assert result.success is False
        assert "not found" in result.summary
