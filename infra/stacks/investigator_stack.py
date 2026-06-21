# infra/stacks/investigator_stack.py
# ─────────────────────────────────────────────────────────
# AWS CDK stack — deploys the complete Incident Investigator
# infrastructure:
#   • Lambda function (container image from ECR)
#   • IAM execution role with least-privilege read-only policies
#   • SNS topic (receives CloudWatch Alarm notifications)
#   • Lambda → SNS subscription
#   • SSM parameters for secrets (ServiceNow credentials)
#   • CloudWatch log group for Lambda
#
# Deploy:
#   cdk deploy --app "python infra/app.py" --profile your-aws-profile
# ─────────────────────────────────────────────────────────

import aws_cdk as cdk
from aws_cdk import (
    aws_lambda       as lambda_,
    aws_iam          as iam,
    aws_sns          as sns,
    aws_sns_subscriptions as subs,
    aws_logs         as logs,
    aws_ssm          as ssm,
    Duration, RemovalPolicy,
)
from constructs import Construct


class IncidentInvestigatorStack(cdk.Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ── 1. IAM Execution Role (least privilege) ──────────
        # The Lambda function assumes this role. All AWS API calls
        # made by the plugins use the permissions granted here.
        execution_role = iam.Role(
            self, "LambdaExecutionRole",
            role_name="aws-incident-investigator-lambda-role",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            description="Execution role for AWS AI Incident Investigator Lambda",
        )

        # Basic Lambda execution (CloudWatch Logs for Lambda's own logs)
        execution_role.add_managed_policy(
            iam.ManagedPolicy.from_aws_managed_policy_name("service-role/AWSLambdaBasicExecutionRole")
        )

        # X-Ray active tracing
        execution_role.add_managed_policy(
            iam.ManagedPolicy.from_aws_managed_policy_name("AWSXRayDaemonWriteAccess")
        )

        # Read-only access for investigation plugins — explicit least-privilege
        execution_role.add_to_policy(iam.PolicyStatement(
            sid="CloudWatchReadOnly",
            effect=iam.Effect.ALLOW,
            actions=[
                "cloudwatch:GetMetricStatistics",
                "cloudwatch:GetMetricData",
                "cloudwatch:ListMetrics",
                "cloudwatch:DescribeAlarms",
            ],
            resources=["*"],
        ))

        execution_role.add_to_policy(iam.PolicyStatement(
            sid="CloudWatchLogsReadOnly",
            effect=iam.Effect.ALLOW,
            actions=[
                "logs:StartQuery",
                "logs:GetQueryResults",
                "logs:DescribeLogGroups",
                "logs:DescribeLogStreams",
                "logs:FilterLogEvents",
            ],
            resources=["*"],
        ))

        execution_role.add_to_policy(iam.PolicyStatement(
            sid="AWSHealthReadOnly",
            effect=iam.Effect.ALLOW,
            actions=[
                "health:DescribeEvents",
                "health:DescribeEventDetails",
                "health:DescribeAffectedEntities",
            ],
            resources=["*"],
        ))

        execution_role.add_to_policy(iam.PolicyStatement(
            sid="EC2ReadOnly",
            effect=iam.Effect.ALLOW,
            actions=[
                "ec2:DescribeInstanceStatus",
                "ec2:DescribeInstances",
            ],
            resources=["*"],
        ))

        execution_role.add_to_policy(iam.PolicyStatement(
            sid="ECSReadOnly",
            effect=iam.Effect.ALLOW,
            actions=[
                "ecs:DescribeServices",
                "ecs:DescribeTasks",
                "ecs:ListTasks",
            ],
            resources=["*"],
        ))

        execution_role.add_to_policy(iam.PolicyStatement(
            sid="RDSReadOnly",
            effect=iam.Effect.ALLOW,
            actions=[
                "rds:DescribeDBInstances",
                "rds:DescribeDBClusters",
            ],
            resources=["*"],
        ))

        execution_role.add_to_policy(iam.PolicyStatement(
            sid="LambdaReadOnly",
            effect=iam.Effect.ALLOW,
            actions=[
                "lambda:GetFunction",
                "lambda:GetFunctionConcurrency",
            ],
            resources=["*"],
        ))

        execution_role.add_to_policy(iam.PolicyStatement(
            sid="XRayReadOnly",
            effect=iam.Effect.ALLOW,
            actions=[
                "xray:GetTraceSummaries",
                "xray:GetServiceGraph",
                "xray:BatchGetTraces",
            ],
            resources=["*"],
        ))

        # Amazon Bedrock — invoke the Claude model
        execution_role.add_to_policy(iam.PolicyStatement(
            sid="BedrockInvoke",
            effect=iam.Effect.ALLOW,
            actions=["bedrock:InvokeModel"],
            resources=[
                f"arn:aws:bedrock:*::foundation-model/anthropic.claude-3-5-sonnet-20241022-v2:0"
            ],
        ))

        # SSM — read ServiceNow credentials
        execution_role.add_to_policy(iam.PolicyStatement(
            sid="SSMReadSecrets",
            effect=iam.Effect.ALLOW,
            actions=["ssm:GetParameter", "ssm:GetParameters"],
            resources=[
                f"arn:aws:ssm:{self.region}:{self.account}:parameter/incident-investigator/*"
            ],
        ))

        # ── 2. SSM Parameters (placeholder values — update before deploy) ──
        # In production, use AWS Secrets Manager or populate these manually.
        ssm.StringParameter(
            self, "ServiceNowInstance",
            parameter_name="/incident-investigator/servicenow/instance",
            string_value="https://CHANGE-ME.service-now.com",
            description="ServiceNow instance URL",
        )
        ssm.StringParameter(
            self, "ServiceNowUsername",
            parameter_name="/incident-investigator/servicenow/username",
            string_value="svc-aws-investigator",
            description="ServiceNow service account username",
        )
        # NOTE: For the password, use aws_secretsmanager or aws_ssm.SecureStringParameter
        # in production. Shown here as plain StringParameter for illustration only.

        # ── 3. CloudWatch Log Group ──────────────────────────
        log_group = logs.LogGroup(
            self, "LambdaLogGroup",
            log_group_name="/aws/lambda/aws-incident-investigator",
            retention=logs.RetentionDays.ONE_MONTH,
            removal_policy=RemovalPolicy.DESTROY,
        )

        # ── 4. Lambda Function (Docker container image) ──────
        # Uses a container image deployed to ECR by the CD pipeline.
        # The CD pipeline pushes the image and updates the Lambda with the new tag.
        fn = lambda_.DockerImageFunction(
            self, "InvestigatorFunction",
            function_name="aws-incident-investigator",
            description="AWS AI Incident Investigator — automated RCA using Amazon Bedrock",
            code=lambda_.DockerImageCode.from_image_asset(
                ".",   # Build from the Dockerfile in the repo root
                # In CD, this is overridden to use the pre-built ECR image
            ),
            role=execution_role,
            timeout=Duration.minutes(10),          # Investigations can take several minutes
            memory_size=512,
            environment={
                "AWS_REGION":           self.region,
                "BEDROCK_MODEL_ID":     "anthropic.claude-3-5-sonnet-20241022-v2:0",
                "BEDROCK_REGION":       "us-east-1",
                "MAX_INVESTIGATION_STEPS": "10",
                "DEFAULT_LOOKBACK_MINUTES": "60",
                # Secrets loaded from SSM at runtime by the application — not env vars
                "SERVICENOW_INSTANCE":  f"{{resolve:ssm:/incident-investigator/servicenow/instance}}",
                "SERVICENOW_USERNAME":  f"{{resolve:ssm:/incident-investigator/servicenow/username}}",
                # SERVICENOW_PASSWORD loaded at runtime via SSM GetParameter
            },
            tracing=lambda_.Tracing.ACTIVE,        # X-Ray tracing
            log_group=log_group,
        )

        # ── 5. SNS Topic (receives CloudWatch Alarm notifications) ──
        alarm_topic = sns.Topic(
            self, "AlarmTopic",
            topic_name="incident-investigator-alarms",
            display_name="AWS Incident Investigator — CloudWatch Alarm Trigger",
        )

        # Subscribe the Lambda to the SNS topic
        alarm_topic.add_subscription(subs.LambdaSubscription(fn))

        # ── 6. Outputs ───────────────────────────────────────
        cdk.CfnOutput(
            self, "LambdaFunctionArn",
            value=fn.function_arn,
            description="ARN of the Incident Investigator Lambda function",
            export_name="IncidentInvestigatorFunctionArn",
        )
        cdk.CfnOutput(
            self, "SNSTopicArn",
            value=alarm_topic.topic_arn,
            description="ARN of the SNS topic — use this as the AlarmActions target in CloudWatch Alarms",
            export_name="IncidentInvestigatorSNSTopicArn",
        )

        # Tag all resources
        cdk.Tags.of(self).add("Project",     "aws-incident-investigator")
        cdk.Tags.of(self).add("ManagedBy",   "aws-cdk")
        cdk.Tags.of(self).add("Environment", "production")
