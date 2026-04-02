#!/bin/bash
# AWS Cloud Monitoring Stack - Setup Script
# Run this script to deploy the full monitoring stack

ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
REGION="us-east-1"
BUCKET_NAME="cloudtrail-logs-${ACCOUNT_ID}"
TRAIL_NAME="main-audit-trail"
SNS_TOPIC_NAME="security-alerts"
EMAIL="ikhlasretbi@gmail.com"

echo "===> [1/6] Creating S3 bucket for CloudTrail logs..."
aws s3api create-bucket \
  --bucket $BUCKET_NAME \
  --region $REGION

aws s3api put-bucket-versioning \
  --bucket $BUCKET_NAME \
  --versioning-configuration Status=Enabled

aws s3api put-bucket-policy \
  --bucket $BUCKET_NAME \
  --policy file://cloudtrail-bucket-policy.json

echo "===> [2/6] Enabling CloudTrail..."
aws cloudtrail create-trail \
  --name $TRAIL_NAME \
  --s3-bucket-name $BUCKET_NAME \
  --is-multi-region-trail \
  --enable-log-file-validation

aws cloudtrail start-logging --name $TRAIL_NAME

echo "===> [3/6] Creating SNS topic for alerts..."
SNS_ARN=$(aws sns create-topic --name $SNS_TOPIC_NAME --query TopicArn --output text)
echo "SNS ARN: $SNS_ARN"

aws sns subscribe \
  --topic-arn $SNS_ARN \
  --protocol email \
  --notification-endpoint $EMAIL

echo "===> [4/6] Creating CloudWatch log group and metric filters..."
aws logs create-log-group --log-group-name CloudTrail/SecurityEvents

# Link CloudTrail to CloudWatch Logs
aws cloudtrail update-trail \
  --name $TRAIL_NAME \
  --cloud-watch-logs-log-group-arn "arn:aws:logs:${REGION}:${ACCOUNT_ID}:log-group:CloudTrail/SecurityEvents:*" \
  --cloud-watch-logs-role-arn "arn:aws:iam::${ACCOUNT_ID}:role/CloudTrail_CloudWatchLogs_Role"

echo "===> [5/6] Deploying CloudWatch alarms..."
python3 cloudwatch_alarms.py --sns-arn $SNS_ARN --account-id $ACCOUNT_ID --region $REGION

echo "===> [6/6] Enabling GuardDuty..."
aws guardduty create-detector --enable --finding-publishing-frequency FIFTEEN_MINUTES

echo ""
echo "===> Stack deployed successfully!"
echo "===> Check your email ($EMAIL) to confirm the SNS subscription."
