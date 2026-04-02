#!/bin/bash
# Deploy GuardDuty auto-responder Lambda

REGION="us-east-1"
ACCOUNT_ID="149536469137"
SNS_ARN="arn:aws:sns:us-east-1:149536469137:security-alerts"
FUNCTION_NAME="guardduty-auto-responder"
ROLE_NAME="Lambda-GuardDuty-Role"

echo "===> [1/5] Creating Lambda IAM role..."
aws iam create-role \
  --role-name $ROLE_NAME \
  --assume-role-policy-document file://lambda/lambda-role.json

aws iam put-role-policy \
  --role-name $ROLE_NAME \
  --policy-name Lambda-GuardDuty-Policy \
  --policy-document file://lambda/lambda-policy.json

ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}"
echo "Role ARN: $ROLE_ARN"
echo "Waiting 10 seconds for role to propagate..."
sleep 10

echo "===> [2/5] Packaging Lambda..."
cd lambda
zip guardduty_responder.zip guardduty_responder.py
cd ..

echo "===> [3/5] Deploying Lambda function..."
aws lambda create-function \
  --function-name $FUNCTION_NAME \
  --runtime python3.12 \
  --role $ROLE_ARN \
  --handler guardduty_responder.lambda_handler \
  --zip-file fileb://lambda/guardduty_responder.zip \
  --environment Variables="{SNS_TOPIC_ARN=$SNS_ARN}" \
  --timeout 30 \
  --region $REGION

echo "===> [4/5] Creating EventBridge rule for GuardDuty findings..."
aws events put-rule \
  --name "GuardDuty-Auto-Response" \
  --event-pattern '{"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"]}' \
  --state ENABLED \
  --region $REGION

LAMBDA_ARN="arn:aws:lambda:${REGION}:${ACCOUNT_ID}:function:${FUNCTION_NAME}"

aws lambda add-permission \
  --function-name $FUNCTION_NAME \
  --statement-id GuardDutyEventBridge \
  --action lambda:InvokeFunction \
  --principal events.amazonaws.com \
  --source-arn "arn:aws:events:${REGION}:${ACCOUNT_ID}:rule/GuardDuty-Auto-Response" \
  --region $REGION

echo "===> [5/5] Linking EventBridge rule to Lambda..."
aws events put-targets \
  --rule "GuardDuty-Auto-Response" \
  --targets "Id=1,Arn=${LAMBDA_ARN}" \
  --region $REGION

echo ""
echo "===> Lambda deployed successfully!"
echo "===> Function: $FUNCTION_NAME"
echo "===> Trigger: Any GuardDuty finding via EventBridge"
