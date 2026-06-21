# infra/app.py — CDK app entry point
import aws_cdk as cdk
from stacks.investigator_stack import IncidentInvestigatorStack

app = cdk.App()

IncidentInvestigatorStack(
    app, "AwsIncidentInvestigatorStack",
    env=cdk.Environment(
        account=app.node.try_get_context("account") or None,
        region=app.node.try_get_context("region")  or "ap-southeast-2",
    ),
    description="AWS AI Incident Investigator — automated RCA using Amazon Bedrock",
)

app.synth()
