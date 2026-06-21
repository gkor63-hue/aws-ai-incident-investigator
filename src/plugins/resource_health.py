# src/plugins/resource_health.py
# ─────────────────────────────────────────────────────────
# Read-only plugin: checks the health and status of specific
# AWS resources — EC2 instances, ECS services, RDS instances,
# and Lambda functions.
#
# IAM permissions required (all read-only):
#   ec2:DescribeInstanceStatus
#   ec2:DescribeInstances
#   ecs:DescribeServices
#   ecs:DescribeTasks
#   rds:DescribeDBInstances
#   lambda:GetFunction
#   lambda:GetFunctionConcurrency
# ─────────────────────────────────────────────────────────

import boto3
from aws_lambda_powertools import Logger

from src.models.schemas import PluginResult, settings

logger = Logger(service="resource-health-plugin")


class ResourceHealthPlugin:
    """
    Read-only plugin for checking the operational health of AWS resources.

    The agent calls these functions to determine whether the affected
    resource itself is healthy, degraded, or in an error state —
    independent of application-layer metrics.
    """

    # ── Tool specs ──────────────────────────────────────────

    EC2_TOOL_SPEC = {
        "name": "get_ec2_instance_health",
        "description": (
            "Check the status and health of one or more EC2 instances. "
            "Returns instance state (running/stopped/terminated), system status checks, "
            "instance status checks, and key metadata. "
            "Use this when the incident involves EC2-based workloads."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "instance_ids": {
                        "type": "array", "items": {"type": "string"},
                        "description": "List of EC2 instance IDs e.g. ['i-0abc123def456789']"
                    }
                },
                "required": ["instance_ids"]
            }
        }
    }

    ECS_TOOL_SPEC = {
        "name": "get_ecs_service_health",
        "description": (
            "Check the health of an ECS (Elastic Container Service) service. "
            "Returns running vs desired task count, deployment status, and "
            "recent events from the service event log. "
            "Use this when the incident involves containerised workloads."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "cluster_name": {"type": "string", "description": "ECS cluster name"},
                    "service_name": {"type": "string", "description": "ECS service name"},
                },
                "required": ["cluster_name", "service_name"]
            }
        }
    }

    RDS_TOOL_SPEC = {
        "name": "get_rds_instance_health",
        "description": (
            "Check the status and health of an RDS database instance. "
            "Returns instance status, engine version, multi-AZ configuration, "
            "storage details, and pending maintenance actions. "
            "Use this when the incident involves database connectivity or performance."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "db_instance_identifier": {
                        "type": "string",
                        "description": "RDS DB instance identifier e.g. 'prod-oracle-db'"
                    }
                },
                "required": ["db_instance_identifier"]
            }
        }
    }

    LAMBDA_TOOL_SPEC = {
        "name": "get_lambda_function_health",
        "description": (
            "Check the configuration and concurrency status of a Lambda function. "
            "Returns function state, runtime, memory, timeout, reserved concurrency, "
            "and last update status. "
            "Use this when the incident involves Lambda functions."
        ),
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "function_name": {"type": "string", "description": "Lambda function name or ARN"}
                },
                "required": ["function_name"]
            }
        }
    }

    def __init__(self):
        region = settings.aws_region
        self._ec2    = boto3.client("ec2",    region_name=region)
        self._ecs    = boto3.client("ecs",    region_name=region)
        self._rds    = boto3.client("rds",    region_name=region)
        self._lambda = boto3.client("lambda", region_name=region)

    # ── EC2 ──────────────────────────────────────────────────

    def get_ec2_instance_health(self, instance_ids: list[str]) -> PluginResult:
        """
        Retrieves EC2 instance state and both status check results.

        Status checks:
          - System status check: tests AWS infrastructure (hardware, network, power)
          - Instance status check: tests the instance's OS and software
          A failing system check usually means AWS infrastructure issue.
          A failing instance check usually means OS or application issue.
        """
        try:
            status_resp = self._ec2.describe_instance_status(
                InstanceIds=instance_ids,
                IncludeAllInstances=True,
            )
            detail_resp = self._ec2.describe_instances(InstanceIds=instance_ids)

            instance_map = {
                i["InstanceId"]: i
                for r in detail_resp["Reservations"]
                for i in r["Instances"]
            }

            results = []
            for s in status_resp["InstanceStatuses"]:
                iid  = s["InstanceId"]
                inst = instance_map.get(iid, {})
                results.append({
                    "instance_id":     iid,
                    "state":           s["InstanceState"]["Name"],
                    "system_check":    s["SystemStatus"]["Status"],
                    "instance_check":  s["InstanceStatus"]["Status"],
                    "instance_type":   inst.get("InstanceType", "unknown"),
                    "az":              inst.get("Placement", {}).get("AvailabilityZone", "unknown"),
                    "private_ip":      inst.get("PrivateIpAddress", "unknown"),
                    "launch_time":     inst.get("LaunchTime", "").isoformat() if hasattr(inst.get("LaunchTime",""), "isoformat") else "",
                })

            lines = [
                f"Instance {r['instance_id']} ({r['instance_type']}, AZ: {r['az']}): "
                f"State={r['state']}, SystemCheck={r['system_check']}, InstanceCheck={r['instance_check']}"
                for r in results
            ]
            return PluginResult(
                success=True, plugin_name="resource_health",
                data={"instances": results},
                summary="\n".join(lines) or "No instance status found."
            )
        except Exception as exc:
            logger.exception("EC2 health check failed")
            return PluginResult(
                success=False, plugin_name="resource_health",
                error=str(exc), summary=f"EC2 health check failed: {exc}"
            )

    # ── ECS ──────────────────────────────────────────────────

    def get_ecs_service_health(self, cluster_name: str, service_name: str) -> PluginResult:
        """
        Retrieves ECS service running/desired task counts and recent events.

        A service with runningCount < desiredCount indicates tasks are crashing
        or failing to place. The events log shows the last 100 service events
        (task placements, failures, scaling activities).
        """
        try:
            response = self._ecs.describe_services(
                cluster=cluster_name,
                services=[service_name],
            )
            if not response["services"]:
                return PluginResult(
                    success=False, plugin_name="resource_health",
                    error="Service not found",
                    summary=f"ECS service '{service_name}' not found in cluster '{cluster_name}'"
                )

            svc = response["services"][0]
            deployments = [
                {
                    "id":         d["id"],
                    "status":     d["status"],
                    "running":    d["runningCount"],
                    "desired":    d["desiredCount"],
                    "failed":     d.get("failedTasks", 0),
                    "created":    d["createdAt"].isoformat() if hasattr(d.get("createdAt",""), "isoformat") else "",
                }
                for d in svc.get("deployments", [])
            ]

            # Last 10 service events (most recent first)
            recent_events = [
                {"created": e["createdAt"].isoformat() if hasattr(e.get("createdAt",""), "isoformat") else "", "message": e["message"]}
                for e in svc.get("events", [])[:10]
            ]

            health_note = ""
            if svc["runningCount"] < svc["desiredCount"]:
                health_note = f"⚠️  WARNING: Only {svc['runningCount']}/{svc['desiredCount']} tasks running. "
                failed_tasks = sum(d.get("failedTasks", 0) for d in svc.get("deployments", []))
                if failed_tasks > 0:
                    health_note += f"{failed_tasks} failed task(s) recorded."

            summary = (
                f"ECS Service: {service_name} in cluster {cluster_name}\n"
                f"Status: {svc['status']}  |  Running: {svc['runningCount']}/{svc['desiredCount']}  {health_note}\n"
                f"Launch type: {svc.get('launchType', 'unknown')}\n"
                f"Recent events:\n" +
                "\n".join(f"  {e['message']}" for e in recent_events)
            )

            return PluginResult(
                success=True, plugin_name="resource_health",
                data={"service": svc["serviceName"], "running": svc["runningCount"],
                      "desired": svc["desiredCount"], "status": svc["status"],
                      "deployments": deployments, "recent_events": recent_events},
                summary=summary
            )
        except Exception as exc:
            logger.exception("ECS health check failed")
            return PluginResult(
                success=False, plugin_name="resource_health",
                error=str(exc), summary=f"ECS health check failed: {exc}"
            )

    # ── RDS ──────────────────────────────────────────────────

    def get_rds_instance_health(self, db_instance_identifier: str) -> PluginResult:
        """Retrieves RDS instance status, engine, and storage information."""
        try:
            response = self._rds.describe_db_instances(
                DBInstanceIdentifier=db_instance_identifier
            )
            db = response["DBInstances"][0]

            result = {
                "identifier":    db["DBInstanceIdentifier"],
                "status":        db["DBInstanceStatus"],
                "engine":        f"{db['Engine']} {db['EngineVersion']}",
                "instance_class":db["DBInstanceClass"],
                "multi_az":      db["MultiAZ"],
                "storage_gb":    db["AllocatedStorage"],
                "storage_type":  db.get("StorageType", "unknown"),
                "endpoint":      db.get("Endpoint", {}).get("Address", "not available"),
                "az":            db.get("AvailabilityZone", "unknown"),
            }

            health_note = ""
            if db["DBInstanceStatus"] != "available":
                health_note = f"⚠️  DB status is '{db['DBInstanceStatus']}' — not normal."

            summary = (
                f"RDS Instance: {result['identifier']}\n"
                f"Status: {result['status']}  {health_note}\n"
                f"Engine: {result['engine']}  |  Class: {result['instance_class']}\n"
                f"Multi-AZ: {result['multi_az']}  |  Storage: {result['storage_gb']} GB ({result['storage_type']})\n"
                f"Endpoint: {result['endpoint']}"
            )
            return PluginResult(
                success=True, plugin_name="resource_health",
                data=result, summary=summary
            )
        except Exception as exc:
            return PluginResult(
                success=False, plugin_name="resource_health",
                error=str(exc), summary=f"RDS health check failed: {exc}"
            )

    # ── Lambda ───────────────────────────────────────────────

    def get_lambda_function_health(self, function_name: str) -> PluginResult:
        """Retrieves Lambda function configuration and concurrency status."""
        try:
            fn     = self._lambda.get_function(FunctionName=function_name)
            config = fn["Configuration"]

            try:
                concurrency = self._lambda.get_function_concurrency(FunctionName=function_name)
                reserved = concurrency.get("ReservedConcurrentExecutions", "unreserved (account limit)")
            except Exception:
                reserved = "unknown"

            result = {
                "function_name":  config["FunctionName"],
                "state":          config.get("State", "unknown"),
                "last_update":    config.get("LastUpdateStatus", "unknown"),
                "runtime":        config.get("Runtime", "unknown"),
                "memory_mb":      config["MemorySize"],
                "timeout_seconds":config["Timeout"],
                "reserved_concurrency": reserved,
                "code_size_bytes":config["CodeSize"],
                "handler":        config["Handler"],
            }

            health_note = ""
            if config.get("State") not in ("Active", None):
                health_note = f"⚠️  Function state: {config.get('State')} — may not be accepting invocations."
            if config.get("LastUpdateStatus") == "Failed":
                health_note += f"  Last update FAILED: {config.get('LastUpdateStatusReason', 'unknown reason')}"

            summary = (
                f"Lambda Function: {result['function_name']}\n"
                f"State: {result['state']}  {health_note}\n"
                f"Runtime: {result['runtime']}  |  Memory: {result['memory_mb']} MB  |  Timeout: {result['timeout_seconds']}s\n"
                f"Reserved concurrency: {result['reserved_concurrency']}\n"
                f"Last update status: {result['last_update']}"
            )
            return PluginResult(
                success=True, plugin_name="resource_health",
                data=result, summary=summary
            )
        except Exception as exc:
            return PluginResult(
                success=False, plugin_name="resource_health",
                error=str(exc), summary=f"Lambda health check failed: {exc}"
            )
