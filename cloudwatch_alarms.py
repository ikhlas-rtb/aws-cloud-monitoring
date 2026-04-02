#!/usr/bin/env python3
"""
cloudwatch_alarms.py
Creates CloudWatch metric filters and alarms for critical security events.
Maps to MITRE ATT&CK and CIS AWS Benchmark controls.
"""

import boto3
import argparse


def create_metric_filter_and_alarm(logs_client, cw_client, log_group, filter_name,
                                    pattern, metric_name, alarm_name,
                                    alarm_desc, sns_arn):
    print(f"  Creating filter: {filter_name}")
    logs_client.put_metric_filter(
        logGroupName=log_group,
        filterName=filter_name,
        filterPattern=pattern,
        metricTransformations=[{
            "metricName": metric_name,
            "metricNamespace": "SecurityMetrics",
            "metricValue": "1",
            "defaultValue": 0
        }]
    )

    cw_client.put_metric_alarm(
        AlarmName=alarm_name,
        AlarmDescription=alarm_desc,
        MetricName=metric_name,
        Namespace="SecurityMetrics",
        Statistic="Sum",
        Period=300,
        EvaluationPeriods=1,
        Threshold=1,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        AlarmActions=[sns_arn],
        TreatMissingData="notBreaching"
    )
    print(f"  Alarm created: {alarm_name}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sns-arn", required=True)
    parser.add_argument("--account-id", required=True)
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args()

    logs_client = boto3.client("logs", region_name=args.region)
    cw_client = boto3.client("cloudwatch", region_name=args.region)
    log_group = "CloudTrail/SecurityEvents"

    alarms = [
        {
            "filter_name": "RootAccountUsageFilter",
            "pattern": '{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != "AwsServiceEvent" }',
            "metric_name": "RootAccountUsage",
            "alarm_name": "CIS-1.1-RootAccountUsage",
            "alarm_desc": "[CIS 1.1] Root account usage detected - MITRE T1078.004"
        },
        {
            "filter_name": "UnauthorizedAPICallsFilter",
            "pattern": '{ ($.errorCode = "AccessDenied") || ($.errorCode = "UnauthorizedOperation") }',
            "metric_name": "UnauthorizedAPICalls",
            "alarm_name": "CIS-3.1-UnauthorizedAPICalls",
            "alarm_desc": "[CIS 3.1] Unauthorized API calls detected"
        },
        {
            "filter_name": "ConsoleLoginWithoutMFAFilter",
            "pattern": '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") }',
            "metric_name": "ConsoleLoginWithoutMFA",
            "alarm_name": "CIS-3.2-ConsoleLoginWithoutMFA",
            "alarm_desc": "[CIS 3.2] Console login without MFA - MITRE T1078"
        },
        {
            "filter_name": "IAMPolicyChangesFilter",
            "pattern": '{ ($.eventName = DeleteGroupPolicy) || ($.eventName = DeleteRolePolicy) || ($.eventName = DeleteUserPolicy) || ($.eventName = PutGroupPolicy) || ($.eventName = PutRolePolicy) || ($.eventName = PutUserPolicy) || ($.eventName = CreatePolicy) || ($.eventName = DeletePolicy) || ($.eventName = AttachRolePolicy) || ($.eventName = DetachRolePolicy) }',
            "metric_name": "IAMPolicyChanges",
            "alarm_name": "CIS-3.4-IAMPolicyChanges",
            "alarm_desc": "[CIS 3.4] IAM policy change detected - MITRE T1484"
        },
        {
            "filter_name": "CloudTrailChangesFilter",
            "pattern": '{ ($.eventName = CreateTrail) || ($.eventName = UpdateTrail) || ($.eventName = DeleteTrail) || ($.eventName = StartLogging) || ($.eventName = StopLogging) }',
            "metric_name": "CloudTrailChanges",
            "alarm_name": "CIS-3.5-CloudTrailChanges",
            "alarm_desc": "[CIS 3.5] CloudTrail configuration changed - MITRE T1562.008"
        },
        {
            "filter_name": "FailedConsoleLoginsFilter",
            "pattern": '{ ($.eventName = ConsoleLogin) && ($.errorMessage = "Failed authentication") }',
            "metric_name": "FailedConsoleLogins",
            "alarm_name": "CIS-3.6-FailedConsoleLogins",
            "alarm_desc": "[CIS 3.6] Multiple failed console logins - MITRE T1110"
        },
        {
            "filter_name": "SecurityGroupChangesFilter",
            "pattern": '{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupEgress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) }',
            "metric_name": "SecurityGroupChanges",
            "alarm_name": "CIS-3.10-SecurityGroupChanges",
            "alarm_desc": "[CIS 3.10] Security group change detected - MITRE T1562"
        },
        {
            "filter_name": "S3BucketPolicyChangesFilter",
            "pattern": '{ ($.eventSource = s3.amazonaws.com) && (($.eventName = PutBucketAcl) || ($.eventName = PutBucketPolicy) || ($.eventName = PutBucketCors) || ($.eventName = DeleteBucketPolicy)) }',
            "metric_name": "S3BucketPolicyChanges",
            "alarm_name": "CIS-3.8-S3BucketPolicyChanges",
            "alarm_desc": "[CIS 3.8] S3 bucket policy change detected - MITRE T1530"
        },
    ]

    print(f"\nDeploying {len(alarms)} CloudWatch alarms...\n")
    for alarm in alarms:
        create_metric_filter_and_alarm(
            logs_client, cw_client, log_group,
            alarm["filter_name"], alarm["pattern"],
            alarm["metric_name"], alarm["alarm_name"],
            alarm["alarm_desc"], args.sns_arn
        )

    print(f"\nAll alarms deployed successfully.")
    print(f"Namespace: SecurityMetrics")
    print(f"Alerts will be sent to: {args.sns_arn}")


if __name__ == "__main__":
    main()
