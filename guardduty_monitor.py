#!/usr/bin/env python3
"""
guardduty_monitor.py
Lists active GuardDuty findings, formats them by severity,
and optionally auto-isolates compromised EC2 instances.
"""

import boto3
import json
import argparse
from datetime import datetime


SEVERITY_LABELS = {
    range(1, 4): "LOW",
    range(4, 7): "MEDIUM",
    range(7, 9): "HIGH",
    range(9, 10): "CRITICAL"
}


def get_severity_label(score):
    for r, label in SEVERITY_LABELS.items():
        if int(score) in r:
            return label
    return "UNKNOWN"


def list_findings(gd_client, detector_id, min_severity=4):
    """List findings above a given severity threshold."""
    finding_ids = gd_client.list_findings(
        DetectorId=detector_id,
        FindingCriteria={
            "Criterion": {
                "severity": {"Gte": min_severity}
            }
        }
    )["FindingIds"]

    if not finding_ids:
        print("No findings above severity threshold.")
        return []

    findings = gd_client.get_findings(
        DetectorId=detector_id,
        FindingIds=finding_ids
    )["Findings"]

    return findings


def isolate_ec2_instance(ec2_client, instance_id, region):
    """
    Isolate a compromised EC2 instance by replacing its security groups
    with an empty isolation group that allows no traffic.
    """
    print(f"\n[AUTO-RESPONSE] Isolating EC2 instance: {instance_id}")

    # Create isolation security group
    vpc_id = ec2_client.describe_instances(
        InstanceIds=[instance_id]
    )["Reservations"][0]["Instances"][0]["VpcId"]

    try:
        sg = ec2_client.create_security_group(
            GroupName=f"ISOLATION-{instance_id}-{int(datetime.now().timestamp())}",
            Description="Auto-isolation group - no inbound/outbound traffic",
            VpcId=vpc_id
        )
        isolation_sg_id = sg["GroupId"]

        # Remove all outbound rules (default allows all)
        ec2_client.revoke_security_group_egress(
            GroupId=isolation_sg_id,
            IpPermissions=[{
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
            }]
        )

        # Apply isolation group to instance
        ec2_client.modify_instance_attribute(
            InstanceId=instance_id,
            Groups=[isolation_sg_id]
        )

        print(f"[AUTO-RESPONSE] Instance {instance_id} isolated successfully.")
        print(f"[AUTO-RESPONSE] Isolation SG: {isolation_sg_id}")
        return isolation_sg_id

    except Exception as e:
        print(f"[ERROR] Failed to isolate instance: {e}")
        return None


def main():
    parser = argparse.ArgumentParser(description="GuardDuty findings monitor")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--min-severity", type=int, default=4,
                        help="Minimum severity score (1-9). Default: 4 (MEDIUM+)")
    parser.add_argument("--auto-isolate", action="store_true",
                        help="Automatically isolate compromised EC2 instances")
    parser.add_argument("--output", default="findings_report.json",
                        help="Output file for findings report")
    args = parser.parse_args()

    gd_client = boto3.client("guardduty", region_name=args.region)
    ec2_client = boto3.client("ec2", region_name=args.region)

    # Get detector
    detectors = gd_client.list_detectors()["DetectorIds"]
    if not detectors:
        print("GuardDuty is not enabled. Run setup.sh first.")
        return

    detector_id = detectors[0]
    print(f"GuardDuty Detector ID: {detector_id}")
    print(f"Fetching findings with severity >= {args.min_severity}...\n")

    findings = list_findings(gd_client, detector_id, args.min_severity)

    report = []
    for f in findings:
        severity = f["Severity"]
        label = get_severity_label(severity)
        entry = {
            "id": f["Id"],
            "type": f["Type"],
            "severity": severity,
            "severity_label": label,
            "title": f["Title"],
            "description": f["Description"],
            "region": f["Region"],
            "created_at": f["CreatedAt"],
            "updated_at": f["UpdatedAt"],
            "account_id": f["AccountId"],
        }

        # Extract affected resource info
        resource = f.get("Resource", {})
        resource_type = resource.get("ResourceType", "Unknown")
        entry["resource_type"] = resource_type

        if resource_type == "Instance":
            instance_id = resource.get("InstanceDetails", {}).get("InstanceId")
            entry["instance_id"] = instance_id
            print(f"[{label}] {f['Type']}")
            print(f"  Title: {f['Title']}")
            print(f"  Instance: {instance_id}")
            print(f"  Severity: {severity}/9")

            if args.auto_isolate and label in ("HIGH", "CRITICAL") and instance_id:
                isolation_sg = isolate_ec2_instance(ec2_client, instance_id, args.region)
                entry["auto_isolated"] = True
                entry["isolation_sg"] = isolation_sg
        else:
            print(f"[{label}] {f['Type']}")
            print(f"  Title: {f['Title']}")
            print(f"  Severity: {severity}/9")

        print()
        report.append(entry)

    # Save report
    with open(args.output, "w") as fh:
        json.dump(report, fh, indent=2, default=str)

    print(f"Report saved to: {args.output}")
    print(f"Total findings: {len(report)}")


if __name__ == "__main__":
    main()
