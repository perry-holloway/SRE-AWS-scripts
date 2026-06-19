#!/usr/bin/env bash
set -euo pipefail

# Detect unauthorized AWS infrastructure changes by comparing live resources
# against Terraform-managed state/configuration.
#
# Terraform drift detection uses:
#   terraform plan -refresh-only -detailed-exitcode
#
# Exit codes:
#   0 = no drift
#   1 = Terraform error
#   2 = drift detected
#
# Optional alerts:
#   --sns-topic-arn arn:aws:sns:REGION:ACCOUNT:TOPIC
#   --webhook-url https://hooks.example.com/...
#
# Requirements:
#   terraform
#   aws CLI v2, if using --sns-topic-arn
#   curl and python3, if using --webhook-url
#
# Examples:
#   ./terraform_aws_drift_alert.sh --terraform-dir ./infra --region us-east-1
#
#   ./terraform_aws_drift_alert.sh \
#     --terraform-dir ./infra \
#     --region us-east-1 \
#     --sns-topic-arn arn:aws:sns:us-east-1:123456789012:terraform-drift
#
#   ./terraform_aws_drift_alert.sh \
#     --terraform-dir ./infra \
#     --workspace prod \
#     --var-file prod.tfvars \
#     --webhook-url https://hooks.example.com/services/xxx

usage() {
  cat <<'EOF'
Usage:
  terraform_aws_drift_alert.sh --terraform-dir DIR --region REGION [options]

Required:
  --terraform-dir DIR       Directory containing Terraform configuration.
  --region REGION           AWS region used for SNS alerts and AWS provider env.

Options:
  --workspace NAME          Terraform workspace to select before checking drift.
  --var-file FILE           Terraform variable file. Can be provided multiple times.
  --sns-topic-arn ARN       SNS topic ARN for drift alerts.
  --webhook-url URL         Generic webhook URL for drift alerts.
  --alert-title TEXT        Alert title. Default: Terraform drift detected.
  --plan-output FILE        Save Terraform plan text to this file.
  --init                    Run terraform init -input=false before planning.
  --help                    Show this help.

Notes:
  This script does not apply, destroy, or modify infrastructure.
  It exits 0 when no drift is found, 1 when drift is found, and 2 on script/tool errors.
EOF
}

TERRAFORM_DIR=""
AWS_REGION_VALUE=""
WORKSPACE=""
SNS_TOPIC_ARN=""
WEBHOOK_URL=""
ALERT_TITLE="Terraform drift detected"
PLAN_OUTPUT=""
RUN_INIT="false"
VAR_FILE_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --terraform-dir)
      TERRAFORM_DIR="$2"
      shift 2
      ;;
    --region)
      AWS_REGION_VALUE="$2"
      shift 2
      ;;
    --workspace)
      WORKSPACE="$2"
      shift 2
      ;;
    --var-file)
      VAR_FILE_ARGS+=("-var-file=$2")
      shift 2
      ;;
    --sns-topic-arn)
      SNS_TOPIC_ARN="$2"
      shift 2
      ;;
    --webhook-url)
      WEBHOOK_URL="$2"
      shift 2
      ;;
    --alert-title)
      ALERT_TITLE="$2"
      shift 2
      ;;
    --plan-output)
      PLAN_OUTPUT="$2"
      shift 2
      ;;
    --init)
      RUN_INIT="true"
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if [[ -z "$TERRAFORM_DIR" || -z "$AWS_REGION_VALUE" ]]; then
  echo "ERROR: --terraform-dir and --region are required" >&2
  usage
  exit 2
fi

if [[ ! -d "$TERRAFORM_DIR" ]]; then
  echo "ERROR: Terraform directory does not exist: $TERRAFORM_DIR" >&2
  exit 2
fi

command -v terraform >/dev/null 2>&1 || { echo "ERROR: terraform is required" >&2; exit 2; }

if [[ -n "$SNS_TOPIC_ARN" ]]; then
  command -v aws >/dev/null 2>&1 || { echo "ERROR: aws CLI is required for SNS alerts" >&2; exit 2; }
fi

if [[ -n "$WEBHOOK_URL" ]]; then
  command -v curl >/dev/null 2>&1 || { echo "ERROR: curl is required for webhook alerts" >&2; exit 2; }
  command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required for webhook alerts" >&2; exit 2; }
fi

export AWS_REGION="$AWS_REGION_VALUE"
export AWS_DEFAULT_REGION="$AWS_REGION_VALUE"

cd "$TERRAFORM_DIR"

if [[ "$RUN_INIT" == "true" ]]; then
  terraform init -input=false
fi

if [[ -n "$WORKSPACE" ]]; then
  terraform workspace select "$WORKSPACE"
fi

PLAN_FILE="$(mktemp)"
trap 'rm -f "$PLAN_FILE"' EXIT

echo "Checking Terraform drift in $(pwd)..."

set +e
terraform plan \
  -refresh-only \
  -detailed-exitcode \
  -no-color \
  -input=false \
  "${VAR_FILE_ARGS[@]}" >"$PLAN_FILE" 2>&1
PLAN_EXIT_CODE=$?
set -e

PLAN_TEXT="$(cat "$PLAN_FILE")"

if [[ -n "$PLAN_OUTPUT" ]]; then
  cp "$PLAN_FILE" "$PLAN_OUTPUT"
fi

send_sns_alert() {
  local message="$1"
  aws sns publish \
    --region "$AWS_REGION_VALUE" \
    --topic-arn "$SNS_TOPIC_ARN" \
    --subject "$ALERT_TITLE" \
    --message "$message" >/dev/null
}

send_webhook_alert() {
  local message="$1"
  python3 - "$ALERT_TITLE" "$message" <<'PY' | curl -sS -X POST -H 'Content-Type: application/json' --data @- "$WEBHOOK_URL" >/dev/null
import json
import sys

title = sys.argv[1]
message = sys.argv[2]
print(json.dumps({"title": title, "message": message}))
PY
}

send_alerts() {
  local message="$1"

  if [[ -n "$SNS_TOPIC_ARN" ]]; then
    send_sns_alert "$message"
    echo "Sent SNS alert to $SNS_TOPIC_ARN"
  fi

  if [[ -n "$WEBHOOK_URL" ]]; then
    send_webhook_alert "$message"
    echo "Sent webhook alert"
  fi
}

case "$PLAN_EXIT_CODE" in
  0)
    echo "OK: no Terraform drift detected."
    exit 0
    ;;
  1)
    echo "ERROR: terraform plan failed:" >&2
    echo "$PLAN_TEXT" >&2
    exit 2
    ;;
  2)
    ALERT_MESSAGE="$(
      cat <<EOF
$ALERT_TITLE

Terraform directory: $(pwd)
Workspace: ${WORKSPACE:-default/current}
Region: $AWS_REGION_VALUE

Terraform detected drift between live AWS infrastructure and Terraform state.
This usually means resources were modified outside the approved Terraform workflow.

Plan output:
$PLAN_TEXT
EOF
    )"

    echo "ALERT: Terraform drift detected."
    echo "$PLAN_TEXT"
    send_alerts "$ALERT_MESSAGE"
    exit 1
    ;;
  *)
    echo "ERROR: unexpected Terraform exit code: $PLAN_EXIT_CODE" >&2
    echo "$PLAN_TEXT" >&2
    exit 2
    ;;
esac
