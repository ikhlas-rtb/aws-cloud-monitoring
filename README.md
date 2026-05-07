# AWS Cloud Monitoring & Security Alerting Stack

A production-style AWS security monitoring setup built with CloudTrail, CloudWatch, GuardDuty, and SNS.
Implements CIS AWS Benchmark controls and includes automated EC2 isolation for compromised instances.

## Architecture

```mermaid
flowchart TD
    A[AWS Account Activity<br/>API calls, console logins, IAM, S3, EC2] --> B[CloudTrail<br/>Multi-region audit trail]
    B --> C[(S3 Bucket<br/>Versioned log storage)]
    B --> D[CloudWatch Logs]
    
    D --> E[Metric Filters<br/>8 CIS Benchmark rules]
    E --> F[CloudWatch Alarms]
    F --> G[SNS Topic]
    G --> H[📧 Email Alerts]
    
    I[GuardDuty<br/>15-min finding frequency] --> J[guardduty_monitor.py]
    J -->|severity >= 7| K[Auto-isolate EC2<br/>Remove from network]
    J -->|severity 4-6| L[List & report findings]
    
    style A fill:#e1f5ff,stroke:#0066cc
    style B fill:#fff4e1,stroke:#ff9900
    style I fill:#ffe1e1,stroke:#cc0000
    style K fill:#ffcccc,stroke:#990000
    style H fill:#d4f4dd,stroke:#00aa00
```

## What Was Built

- **CloudTrail** — Multi-region audit trail logging all AWS API calls to S3
- **CloudWatch Alarms** — 8 security alarms mapped to CIS AWS Benchmark and MITRE ATT&CK
- **GuardDuty** — Threat detection with 15-minute finding publish frequency
- **SNS Alerts** — Email notifications on any alarm trigger
- **Auto-Isolation** — Python script that automatically removes compromised EC2 instances from network

## Detection Rules (CIS AWS Benchmark)

| Alarm | CIS Control | MITRE ATT&CK |
|-------|-------------|--------------|
| Root account usage | CIS 1.1 | T1078.004 |
| Unauthorized API calls | CIS 3.1 | T1078 |
| Console login without MFA | CIS 3.2 | T1078 |
| IAM policy changes | CIS 3.4 | T1484 |
| CloudTrail configuration changes | CIS 3.5 | T1562.008 |
| Failed console logins | CIS 3.6 | T1110 |
| S3 bucket policy changes | CIS 3.8 | T1530 |
| Security group changes | CIS 3.10 | T1562 |

## Setup

### Prerequisites
- AWS CLI configured with appropriate permissions
- Python 3.8+

```bash
pip install -r requirements.txt
```

### Deploy the stack

```bash
chmod +x setup.sh
./setup.sh
```

Confirm the SNS email subscription when you receive the confirmation email.

### Monitor GuardDuty findings

```bash
# List all MEDIUM+ findings
python3 guardduty_monitor.py --min-severity 4

# List HIGH+ findings with auto-isolation of compromised EC2 instances
python3 guardduty_monitor.py --min-severity 7 --auto-isolate
```

## Files

| File | Purpose |
|------|---------|
| `setup.sh` | Deploys full stack (CloudTrail, SNS, CloudWatch, GuardDuty) |
| `cloudwatch_alarms.py` | Creates metric filters and alarms programmatically |
| `guardduty_monitor.py` | Fetches findings and auto-isolates compromised instances |
| `cloudtrail-bucket-policy.json` | S3 bucket policy for CloudTrail log delivery |

## Skills Demonstrated

`AWS` `CloudTrail` `CloudWatch` `GuardDuty` `SNS` `boto3` `Python`
`CIS AWS Benchmark` `MITRE ATT&CK` `Cloud Security` `Incident Response Automation`
`Security Monitoring` `AWS CLI` `Infrastructure Auditing`
