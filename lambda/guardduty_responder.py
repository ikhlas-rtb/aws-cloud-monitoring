"""
guardduty_responder.py
Lambda function triggered by EventBridge on GuardDuty findings.
Actions:
  - HIGH/CRITICAL: isolate the compromised EC2 instance + send enriched SNS alert
  - MEDIUM: send enriched SNS alert only
  - LOW: log only
"""

import boto3
import json
import os
from datetime import datetime

SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]

ec2 = boto3.client("ec2")
sns = boto3.client("sns")


def isolate_instance(instance_id, vpc_id, finding_id):
    """Replace instance security groups with an empty isolation group."""
    sg_name = f"ISOLATED-{instance_id[:8]}-{int(datetime.utcnow().timestamp())}"

    sg = ec2.create_security_group(
        GroupName=sg_name,
        Description=f"Auto-isolation - GuardDuty finding {finding_id}",
        VpcId=vpc_id
    )
    isolation_sg_id = sg["GroupId"]

    # Remove default outbound rule
    ec2.revoke_security_group_egress(
        GroupId=isolation_sg_id,
        IpPermissions=[{
            "IpProtocol": "-1",
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
        }]
    )

    # Apply isolation group to instance
    ec2.modify_instance_attribute(
        InstanceId=instance_id,
        Groups=[isolation_sg_id]
    )

    return isolation_sg_id


def get_severity_label(score):
    if score >= 9:
        return "CRITICAL"
    elif score >= 7:
        return "HIGH"
    elif score >= 4:
        return "MEDIUM"
    return "LOW"


def lambda_handler(event, context):
    print(f"Event received: {json.dumps(event)}")

    detail = event.get("detail", {})
    finding_id = detail.get("id", "unknown")
    finding_type = detail.get("type", "unknown")
    severity = float(detail.get("severity", 0))
    severity_label = get_severity_label(severity)
    title = detail.get("title", "No title")
    description = detail.get("description", "No description")
    region = detail.get("region", "unknown")
    account_id = detail.get("accountId", "unknown")

    resource = detail.get("resource", {})
    resource_type = resource.get("resourceType", "Unknown")

    print(f"Finding: {finding_type} | Severity: {severity_label} ({severity})")

    isolation_result = "N/A"

    # Auto-isolate EC2 for HIGH/CRITICAL findings
    if severity_label in ("HIGH", "CRITICAL") and resource_type == "Instance":
        instance_details = resource.get("instanceDetails", {})
        instance_id = instance_details.get("instanceId")
        vpc_id = instance_details.get("networkInterfaces", [{}])[0].get("vpcId")

        if instance_id and vpc_id:
            print(f"Isolating instance {instance_id} in VPC {vpc_id}")
            try:
                isolation_sg = isolate_instance(instance_id, vpc_id, finding_id)
                isolation_result = f"ISOLATED — SG: {isolation_sg}"
                print(f"Instance {instance_id} isolated successfully")
            except Exception as e:
                isolation_result = f"ISOLATION FAILED: {str(e)}"
                print(f"Isolation failed: {e}")

    # Send SNS alert for MEDIUM+
    if severity_label in ("MEDIUM", "HIGH", "CRITICAL"):
        message = f"""
GUARDDUTY SECURITY ALERT
=========================
Severity  : {severity_label} ({severity}/9)
Type      : {finding_type}
Title     : {title}
Region    : {region}
Account   : {account_id}
Finding ID: {finding_id}

Description:
{description}

Resource Type : {resource_type}
Auto-Response : {isolation_result}

Time: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC
=========================
"""
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"[{severity_label}] GuardDuty: {finding_type}",
            Message=message
        )
        print("SNS alert sent")

    return {
        "statusCode": 200,
        "finding_id": finding_id,
        "severity": severity_label,
        "action_taken": isolation_result
    }
