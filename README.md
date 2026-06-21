# AWS AI Incident Investigator

An AI-powered incident investigation tool that automatically analyses AWS CloudWatch Alarms,
queries live AWS telemetry, and posts a Root Cause Analysis (RCA) report to ServiceNow —
powered by **Amazon Bedrock (Claude 3.5 Sonnet)** and **AWS Lambda**.

---

## Architecture

```
CloudWatch Alarm fires
    ↓
SNS Topic
    ↓
AWS Lambda (Python 3.12, container image)
    ↓
Bedrock Converse API (Claude 3.5 Sonnet)
    ↓  ← tool use loop
    ├── CloudWatch Metrics Plugin      (read-only)
    ├── CloudWatch Logs Insights Plugin (read-only)
    ├── AWS Health Events Plugin       (read-only)
    ├── Resource Health Plugin         (EC2/ECS/RDS/Lambda — read-only)
    ├── X-Ray Traces Plugin            (read-only)
    └── ServiceNow Plugin              (WRITE — posts RCA report)
```

## AWS vs Azure — Component Mapping

| Azure Component | AWS Equivalent Used Here |
|---|---|
| Azure OpenAI (GPT-4o) | Amazon Bedrock (Claude 3.5 Sonnet) |
| Azure Functions | AWS Lambda |
| Azure Monitor / App Insights | Amazon CloudWatch (Metrics + Logs) |
| Azure Resource Health | AWS Health API |
| Application Insights distributed traces | AWS X-Ray |
| Managed Identity | IAM Role (Lambda execution role) |
| Bicep | AWS CDK (Python) |
| Azure OIDC in GitHub Actions | AWS OIDC in GitHub Actions |

---

## Project Structure

```
aws-ai-incident-investigator/
├── .github/workflows/
│   ├── ci.yml              — Lint, type-check, test, Docker build
│   └── cd.yml              — Build ECR image, update Lambda, smoke test
├── src/
│   ├── handler.py          — Lambda entry point (parses SNS/alarm events)
│   ├── agent/
│   │   └── investigator.py — Bedrock Converse API agent + tool dispatch loop
│   ├── plugins/
│   │   ├── cloudwatch_metrics.py   — CloudWatch GetMetricStatistics
│   │   ├── cloudwatch_logs.py      — CloudWatch Logs Insights queries
│   │   ├── aws_health.py           — AWS Health API events
│   │   ├── resource_health.py      — EC2 / ECS / RDS / Lambda status
│   │   ├── xray_traces.py          — X-Ray trace summaries + service map
│   │   └── servicenow.py           — Posts RCA work note to ServiceNow
│   └── models/
│       └── schemas.py      — Pydantic models and settings
├── infra/
│   ├── app.py              — CDK app entry point
│   └── stacks/
│       └── investigator_stack.py  — Lambda, IAM role, SNS, SSM parameters
├── tests/
│   ├── test_plugins.py     — Unit tests (all AWS calls mocked)
│   └── test_handler.py     — Handler event parsing tests
├── Dockerfile              — Lambda container image (two-stage build)
├── requirements.txt        — Runtime dependencies
├── requirements-dev.txt    — Dev + test dependencies (includes CDK)
└── .env.example
```

---

## Prerequisites

- AWS account with access to Amazon Bedrock in `us-east-1`
  (Claude 3.5 Sonnet must be enabled — request access in the Bedrock console)
- Python 3.12
- Docker Desktop
- AWS CLI v2
- Node.js (for CDK: `npm install -g aws-cdk`)
- GitHub repository with Actions enabled

---

## Local Setup

```bash
git clone https://github.com/your-org/aws-ai-incident-investigator
cd aws-ai-incident-investigator

python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

cp .env.example .env
# Edit .env with your values

# Run tests (no AWS credentials needed — all mocked)
pytest tests/ -v
```

---

## Section 4 — Creating the GitHub Actions IAM Role (OIDC)

Create an IAM Role that GitHub Actions can assume via OIDC.

```bash
# 1. Create the OIDC identity provider (one-time per account)
aws iam create-open-id-connect-provider \
  --url https://token.actions.githubusercontent.com \
  --client-id-list sts.amazonaws.com \
  --thumbprint-list 6938fd4d98bab03faadb97b34396831e3780aea1

# 2. Create the trust policy (replace YOUR-ORG and YOUR-REPO)
cat > trust-policy.json << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {
      "Federated": "arn:aws:iam::ACCOUNT-ID:oidc-provider/token.actions.githubusercontent.com"
    },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
      },
      "StringLike": {
        "token.actions.githubusercontent.com:sub": "repo:YOUR-ORG/aws-ai-incident-investigator:*"
      }
    }
  }]
}
EOF

# 3. Create the role
aws iam create-role \
  --role-name github-actions-incident-investigator \
  --assume-role-policy-document file://trust-policy.json

# 4. Attach required policies
aws iam attach-role-policy \
  --role-name github-actions-incident-investigator \
  --policy-arn arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPowerUser

aws iam attach-role-policy \
  --role-name github-actions-incident-investigator \
  --policy-arn arn:aws:iam::aws:policy/AWSLambda_FullAccess

aws iam attach-role-policy \
  --role-name github-actions-incident-investigator \
  --policy-arn arn:aws:iam::aws:policy/AWSCloudFormationFullAccess  # For CDK
```

Add `AWS_ROLE_ARN`, `AWS_ACCOUNT_ID`, and `AWS_REGION` to GitHub Secrets.

---

## Deploying the Infrastructure

```bash
cd infra
cdk bootstrap aws://ACCOUNT-ID/ap-southeast-2
cdk deploy AwsIncidentInvestigatorStack \
  --context account=ACCOUNT-ID \
  --context region=ap-southeast-2
```

The CDK stack outputs:
- `LambdaFunctionArn` — the Lambda function ARN
- `SNSTopicArn` — **use this as the `AlarmActions` target in your CloudWatch Alarms**

---

## Connecting a CloudWatch Alarm

To trigger an investigation automatically when an alarm fires:

```bash
# Add the SNS topic as an action on an existing alarm
aws cloudwatch put-metric-alarm \
  --alarm-name "HighCPU-prod-api" \
  --alarm-description "INC0012345: CPU > 90% on prod-api-server" \
  --alarm-actions arn:aws:sns:ap-southeast-2:ACCOUNT:incident-investigator-alarms \
  --namespace AWS/EC2 \
  --metric-name CPUUtilization \
  --dimensions Name=InstanceId,Value=i-0abc123 \
  --period 300 \
  --evaluation-periods 2 \
  --threshold 90 \
  --comparison-operator GreaterThanOrEqualToThreshold \
  --statistic Average
```

**Important:** Include the ServiceNow ticket number in the `--alarm-description`.
The investigator extracts the ticket number automatically using a regex pattern
(`INC\d+` or `P\d{7}`).

---

## Manual Investigation

Invoke the Lambda directly without a CloudWatch Alarm:

```bash
aws lambda invoke \
  --function-name aws-incident-investigator \
  --region ap-southeast-2 \
  --cli-binary-format raw-in-base64-out \
  --payload '{
    "incident_summary": "Database connection timeouts on prod-rds-01",
    "affected_resource_arn": "arn:aws:rds:ap-southeast-2:123456789:db:prod-rds-01",
    "region": "ap-southeast-2",
    "servicenow_ticket": "INC0099001",
    "lookback_minutes": 30
  }' \
  /tmp/response.json

cat /tmp/response.json
```
