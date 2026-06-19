#!/usr/bin/env bash
set -euo pipefail

# Identify unused EBS volumes, release unassociated Elastic IPs, and export
# older CloudWatch Logs to S3.
#
# Requirements:
#   aws CLI v2
#   jq
#
# Safety:
#   This script is dry-run by default. Add --execute to delete/release resources.
#
# Examples:
#   ./aws_cleanup_storage_network_logs.sh ebs --region us-east-1
#   ./aws_cleanup_storage_network_logs.sh ebs --region us-east-1 --min-age-days 7 --execute
#   ./aws_cleanup_storage_network_logs.sh eip --region us-east-1 --execute
#   ./aws_cleanup_storage_network_logs.sh logs --region us-east-1 --log-group /aws/app/prod \
#     --s3-bucket my-log-archive --days-old 30 --execute

usage() {
  cat <<'EOF'
Usage:
  aws_cleanup_storage_network_logs.sh COMMAND [options]

Commands:
  ebs    Find unattached EBS volumes and optionally delete them.
  eip    Find unassociated Elastic IPs and optionally release them.
  logs   Export older CloudWatch Logs to S3 for archival.

Common options:
  --region REGION       AWS region.
  --execute             Actually perform delete/release/export. Default is dry-run.

EBS options:
  --min-age-days N      Only delete available volumes older than N days. Default: 7.

CloudWatch Logs options:
  --log-group NAME      CloudWatch log group to export.
  --s3-bucket BUCKET    Destination S3 bucket.
  --s3-prefix PREFIX    Destination prefix. Default: cloudwatch-archive.
  --days-old N          Export logs older than N days. Default: 30.
  --retention-days N    After successful export, set log retention to N days. Optional.

Examples:
  ./aws_cleanup_storage_network_logs.sh ebs --region us-east-1
  ./aws_cleanup_storage_network_logs.sh eip --region us-east-1 --execute
  ./aws_cleanup_storage_network_logs.sh logs --region us-east-1 --log-group /aws/app/prod --s3-bucket my-bucket --execute
EOF
}

require_tools() {
  command -v aws >/dev/null 2>&1 || { echo "ERROR: aws CLI is required" >&2; exit 2; }
  command -v jq >/dev/null 2>&1 || { echo "ERROR: jq is required" >&2; exit 2; }
}

epoch_ms_days_ago() {
  local days="$1"
  python3 - "$days" <<'PY'
import sys, time
days = int(sys.argv[1])
print(int((time.time() - days * 86400) * 1000))
PY
}

epoch_seconds_days_ago() {
  local days="$1"
  python3 - "$days" <<'PY'
import sys, time
days = int(sys.argv[1])
print(int(time.time() - days * 86400))
PY
}

parse_common_args() {
  REGION=""
  EXECUTE="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --region)
        REGION="$2"
        shift 2
        ;;
      --execute)
        EXECUTE="true"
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

  if [[ -z "$REGION" ]]; then
    echo "ERROR: --region is required" >&2
    exit 2
  fi
}

cleanup_ebs() {
  local region=""
  local execute="false"
  local min_age_days="7"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --region)
        region="$2"
        shift 2
        ;;
      --min-age-days)
        min_age_days="$2"
        shift 2
        ;;
      --execute)
        execute="true"
        shift
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        echo "ERROR: unknown ebs option: $1" >&2
        exit 2
        ;;
    esac
  done

  [[ -n "$region" ]] || { echo "ERROR: --region is required" >&2; exit 2; }

  local cutoff_epoch
  cutoff_epoch="$(epoch_seconds_days_ago "$min_age_days")"

  echo "Scanning for unattached EBS volumes in $region older than $min_age_days days..."

  aws ec2 describe-volumes \
    --region "$region" \
    --filters Name=status,Values=available \
    --output json |
    jq -r --argjson cutoff "$cutoff_epoch" '
      .Volumes[]
      | select((.CreateTime | fromdateiso8601) < $cutoff)
      | [.VolumeId, .Size, .CreateTime, (.AvailabilityZone // "-")]
      | @tsv
    ' |
    while IFS=$'\t' read -r volume_id size create_time az; do
      [[ -n "$volume_id" ]] || continue
      if [[ "$execute" == "true" ]]; then
        echo "Deleting EBS volume $volume_id size=${size}GiB az=$az created=$create_time"
        aws ec2 delete-volume --region "$region" --volume-id "$volume_id"
      else
        echo "DRY-RUN: would delete EBS volume $volume_id size=${size}GiB az=$az created=$create_time"
      fi
    done

  [[ "$execute" == "true" ]] || echo "Dry-run only. Re-run with --execute to delete volumes."
}

cleanup_eip() {
  local region=""
  local execute="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --region)
        region="$2"
        shift 2
        ;;
      --execute)
        execute="true"
        shift
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        echo "ERROR: unknown eip option: $1" >&2
        exit 2
        ;;
    esac
  done

  [[ -n "$region" ]] || { echo "ERROR: --region is required" >&2; exit 2; }

  echo "Scanning for unassociated Elastic IPs in $region..."

  aws ec2 describe-addresses --region "$region" --output json |
    jq -r '
      .Addresses[]
      | select((.AssociationId == null) and (.NetworkInterfaceId == null) and (.InstanceId == null))
      | [.AllocationId, (.PublicIp // "-")]
      | @tsv
    ' |
    while IFS=$'\t' read -r allocation_id public_ip; do
      [[ -n "$allocation_id" ]] || continue
      if [[ "$execute" == "true" ]]; then
        echo "Releasing Elastic IP $public_ip allocation_id=$allocation_id"
        aws ec2 release-address --region "$region" --allocation-id "$allocation_id"
      else
        echo "DRY-RUN: would release Elastic IP $public_ip allocation_id=$allocation_id"
      fi
    done

  [[ "$execute" == "true" ]] || echo "Dry-run only. Re-run with --execute to release Elastic IPs."
}

archive_cloudwatch_logs() {
  local region=""
  local execute="false"
  local log_group=""
  local s3_bucket=""
  local s3_prefix="cloudwatch-archive"
  local days_old="30"
  local retention_days=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --region)
        region="$2"
        shift 2
        ;;
      --log-group)
        log_group="$2"
        shift 2
        ;;
      --s3-bucket)
        s3_bucket="$2"
        shift 2
        ;;
      --s3-prefix)
        s3_prefix="$2"
        shift 2
        ;;
      --days-old)
        days_old="$2"
        shift 2
        ;;
      --retention-days)
        retention_days="$2"
        shift 2
        ;;
      --execute)
        execute="true"
        shift
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        echo "ERROR: unknown logs option: $1" >&2
        exit 2
        ;;
    esac
  done

  [[ -n "$region" ]] || { echo "ERROR: --region is required" >&2; exit 2; }
  [[ -n "$log_group" ]] || { echo "ERROR: --log-group is required" >&2; exit 2; }
  [[ -n "$s3_bucket" ]] || { echo "ERROR: --s3-bucket is required" >&2; exit 2; }

  local from_ms
  local to_ms
  from_ms="0"
  to_ms="$(epoch_ms_days_ago "$days_old")"

  local safe_group
  safe_group="$(echo "$log_group" | sed 's#[^A-Za-z0-9._-]#_#g')"
  local destination_prefix="${s3_prefix}/${safe_group}/older-than-${days_old}-days/$(date -u +%Y-%m-%dT%H-%M-%SZ)"

  echo "CloudWatch Logs export request:"
  echo "  log_group=$log_group"
  echo "  destination=s3://$s3_bucket/$destination_prefix"
  echo "  from_epoch_ms=$from_ms"
  echo "  to_epoch_ms=$to_ms"

  if [[ "$execute" != "true" ]]; then
    echo "DRY-RUN: would create CloudWatch Logs export task."
    if [[ -n "$retention_days" ]]; then
      echo "DRY-RUN: would set retention for $log_group to $retention_days days after export."
    fi
    echo "Dry-run only. Re-run with --execute to create export task."
    return 0
  fi

  local task_id
  task_id="$(
    aws logs create-export-task \
      --region "$region" \
      --log-group-name "$log_group" \
      --from "$from_ms" \
      --to "$to_ms" \
      --destination "$s3_bucket" \
      --destination-prefix "$destination_prefix" \
      --query taskId \
      --output text
  )"

  echo "Created CloudWatch Logs export task: $task_id"
  echo "CloudWatch Logs exports are delivered to S3 as gzip-compressed files by AWS."

  if [[ -n "$retention_days" ]]; then
    echo "Setting retention for $log_group to $retention_days days..."
    aws logs put-retention-policy \
      --region "$region" \
      --log-group-name "$log_group" \
      --retention-in-days "$retention_days"
  fi
}

main() {
  require_tools

  if [[ $# -lt 1 ]]; then
    usage
    exit 2
  fi

  local command="$1"
  shift

  case "$command" in
    ebs)
      cleanup_ebs "$@"
      ;;
    eip)
      cleanup_eip "$@"
      ;;
    logs)
      archive_cloudwatch_logs "$@"
      ;;
    --help|-h)
      usage
      ;;
    *)
      echo "ERROR: unknown command: $command" >&2
      usage
      exit 2
      ;;
  esac
}

main "$@"
